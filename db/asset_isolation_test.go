package db

import (
	"fmt"
	"testing"
	"time"
)

func TestIsolatedTasksDoNotPolluteReusedIPOrHTTPAssets(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	taskA, err := d.CreateTaskWithOptions("iso-a", "goal A", TaskCreateOptions{IsolateAssets: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTaskCascade(taskA.ID, true, false) //nolint:errcheck
	taskB, err := d.CreateTaskWithOptions("iso-b", "goal B", TaskCreateOptions{IsolateAssets: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTaskCascade(taskB.ID, true, false) //nolint:errcheck

	suffix := time.Now().UnixNano()
	reusedIP := fmt.Sprintf("10.250.%d.%d", (suffix/250)%250, suffix%250+1)
	reusedURL := fmt.Sprintf("http://%s:80", reusedIP)

	ipA1, err := d.Assets().UpsertIP(UpsertIPReq{
		IP:        reusedIP,
		OpenPorts: []PortService{{Port: 6379, Service: "redis"}},
		TaskID:    taskA.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Intra-task upsert must still dedup and merge ports within taskA.
	ipA2, err := d.Assets().UpsertIP(UpsertIPReq{
		IP:        reusedIP,
		OpenPorts: []PortService{{Port: 5005, Service: "jdwp"}},
		TaskID:    taskA.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ipA2 != ipA1 {
		t.Fatalf("intra-task IP upsert should dedup: %d != %d", ipA2, ipA1)
	}

	// Second isolated task reusing the exact same IP gets a fresh, unpolluted row.
	ipB, err := d.Assets().UpsertIP(UpsertIPReq{
		IP:        reusedIP,
		OpenPorts: []PortService{{Port: 80, Service: "http"}},
		TaskID:    taskB.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ipB == ipA1 {
		t.Fatalf("isolated tasks unexpectedly shared IP asset row id=%d", ipB)
	}

	assetsB, err := d.Assets().QueryByTask(taskB.ID, "ip", 10, 0)
	if err != nil || len(assetsB) != 1 {
		t.Fatalf("taskB IP assets=%+v err=%v", assetsB, err)
	}
	if len(assetsB[0].OpenPorts) != 1 {
		t.Fatalf("taskB IP leaked ports from taskA: %+v", assetsB[0].OpenPorts)
	}

	// Same isolation guarantee for HTTP service technologies on reused URL.
	svcA, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{
		URL:          reusedURL,
		Technologies: []string{"Cacti 1.2.24"},
		IP:           reusedIP,
		TaskID:       taskA.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	svcB, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{
		URL:          reusedURL,
		Technologies: []string{"PHP/7.4.33"},
		IP:           reusedIP,
		TaskID:       taskB.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if svcB == svcA {
		t.Fatalf("isolated tasks unexpectedly shared HTTP service row id=%d", svcB)
	}

	svcsB, err := d.Assets().QueryByTask(taskB.ID, "service", 10, 0)
	if err != nil || len(svcsB) != 1 {
		t.Fatalf("taskB service assets=%+v err=%v", svcsB, err)
	}
	if len(svcsB[0].Technologies) != 1 || svcsB[0].Technologies[0] != "PHP/7.4.33" {
		t.Fatalf("taskB service leaked technologies from taskA: %+v", svcsB[0].Technologies)
	}
}

func TestEnvIsolateTaskAssetsIsolatesNonSharedTasks(t *testing.T) {
	t.Setenv("ARTEX_ISOLATE_TASK_ASSETS", "1")
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	taskA, err := d.CreateTask("env-iso-a", "goal A", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTaskCascade(taskA.ID, true, false) //nolint:errcheck
	taskB, err := d.CreateTask("env-iso-b", "goal B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTaskCascade(taskB.ID, true, false) //nolint:errcheck

	if !taskA.IsolateAssets || !taskB.IsolateAssets {
		t.Fatalf("expected env flag to persist isolate_assets=true: A=%v B=%v", taskA.IsolateAssets, taskB.IsolateAssets)
	}

	suffix := time.Now().UnixNano()
	reusedIP := fmt.Sprintf("10.252.%d.%d", (suffix/250)%250, suffix%250+1)
	idA, err := d.Assets().UpsertIP(UpsertIPReq{IP: reusedIP, OpenPorts: []PortService{{Port: 6379, Service: "redis"}}, TaskID: taskA.ID})
	if err != nil {
		t.Fatal(err)
	}
	idB, err := d.Assets().UpsertIP(UpsertIPReq{IP: reusedIP, OpenPorts: []PortService{{Port: 80, Service: "http"}}, TaskID: taskB.ID})
	if err != nil {
		t.Fatal(err)
	}
	if idA == idB {
		t.Fatalf("ARTEX_ISOLATE_TASK_ASSETS=1 failed to isolate reused IP: both got id=%d", idA)
	}
}

func TestDefaultAndSharedTasksStillDedupReusedIPAssets(t *testing.T) {
	t.Setenv("ARTEX_ISOLATE_TASK_ASSETS", "")
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	taskA, err := d.CreateTaskWithOptions("shared-a", "goal A", TaskCreateOptions{ShareGlobalAssets: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTaskCascade(taskA.ID, true, false) //nolint:errcheck
	taskB, err := d.CreateTaskWithOptions("shared-b", "goal B", TaskCreateOptions{ShareGlobalAssets: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTaskCascade(taskB.ID, true, false) //nolint:errcheck

	suffix := time.Now().UnixNano()
	sharedIP := fmt.Sprintf("10.251.%d.%d", (suffix/250)%250, suffix%250+1)

	idA, err := d.Assets().UpsertIP(UpsertIPReq{
		IP:        sharedIP,
		OpenPorts: []PortService{{Port: 80, Service: "http"}},
		TaskID:    taskA.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Assets().DeleteByIDs([]int64{idA}) //nolint:errcheck
	idB, err := d.Assets().UpsertIP(UpsertIPReq{
		IP:        sharedIP,
		OpenPorts: []PortService{{Port: 443, Service: "https"}},
		TaskID:    taskB.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if idB != idA {
		t.Fatalf("shared tasks should still dedup on global pool: %d != %d", idB, idA)
	}
}
