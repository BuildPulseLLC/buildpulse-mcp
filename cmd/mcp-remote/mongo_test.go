package main

import (
	"context"
	"strings"
	"sync"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/drivertest"
)

// sentCommand is one command the code under test sent to the database.
type sentCommand struct {
	name       string
	collection string
	filter     bson.M
}

// mockDatabase points dbClient at a scripted deployment: the responses are
// handed out in order, one per command, and every command sent is recorded.
func mockDatabase(t *testing.T, responses ...bson.D) func() []sentCommand {
	t.Helper()
	t.Setenv("ENVIRONMENT", "development")
	var mu sync.Mutex
	var sent []sentCommand
	md := drivertest.NewMockDeployment(responses...)
	opts := options.Client().SetMonitor(&event.CommandMonitor{
		Started: func(_ context.Context, e *event.CommandStartedEvent) {
			var cmd bson.M
			_ = bson.Unmarshal(e.Command, &cmd)
			c := sentCommand{name: e.CommandName}
			c.collection, _ = cmd[e.CommandName].(string)
			switch f := cmd["filter"].(type) {
			case bson.M:
				c.filter = f
			case bson.D:
				c.filter = bson.M{}
				for _, el := range f {
					c.filter[el.Key] = el.Value
				}
			}
			mu.Lock()
			sent = append(sent, c)
			mu.Unlock()
		},
	})
	opts.Deployment = md
	client, err := mongo.Connect(opts)
	if err != nil {
		t.Fatalf("connect to the mock deployment: %v", err)
	}
	saved := dbClient
	dbClient = client
	t.Cleanup(func() {
		dbClient = saved
		_ = client.Disconnect(context.Background())
	})
	return func() []sentCommand { mu.Lock(); defer mu.Unlock(); return append([]sentCommand(nil), sent...) }
}

func cursorOf(collection string, docs ...bson.D) bson.D {
	batch := bson.A{}
	for _, d := range docs {
		batch = append(batch, d)
	}
	return bson.D{{Key: "ok", Value: 1}, {Key: "cursor", Value: bson.D{
		{Key: "id", Value: int64(0)}, {Key: "ns", Value: "development." + collection}, {Key: "firstBatch", Value: batch}}}}
}

// The case the email lookup existed for, turned around: someone signs in
// whose subject has no user record, with an email address that IS on another
// person's record (an address in an ID token is not proof of owning it).
// They must get no organizations, and the database must never be asked for a
// user by email. The responses queued after the first are what the old
// lookup would have been given: the other person's record and memberships.
func TestOrgResolutionNeverFallsBackToEmail(t *testing.T) {
	sent := mockDatabase(t,
		cursorOf("users"), // nobody with this subject
		cursorOf("users", bson.D{{Key: "id", Value: "victim-sub"}, {Key: "email", Value: "victim@example.com"}}),
		cursorOf("memberships", bson.D{{Key: "organizationId", Value: "victim-org"}}),
	)
	orgs, err := resolveUserOrgs(context.Background(), "attacker-sub", "victim@example.com")
	if err == nil || len(orgs) != 0 {
		t.Fatalf("a subject with no user record resolved organizations %v (err %v)", orgs, err)
	}
	if strings.Contains(err.Error(), "victim@example.com") {
		t.Errorf("the error carries the email address: %v", err)
	}
	cmds := sent()
	if len(cmds) != 1 {
		t.Fatalf("%d commands sent, want exactly the one lookup by subject: %+v", len(cmds), cmds)
	}
	if c := cmds[0]; c.name != "find" || c.collection != "users" || len(c.filter) != 1 || c.filter["id"] != "attacker-sub" {
		t.Fatalf("the lookup was not by subject alone: %+v", c)
	}
	for _, c := range cmds {
		if _, byEmail := c.filter["email"]; byEmail {
			t.Fatalf("a user was looked up by email: %+v", c)
		}
	}
}

// The ordinary sign-in is unchanged: the record is found by subject and the
// active, non-sandbox memberships of that same id are returned.
func TestOrgResolutionBySubject(t *testing.T) {
	sent := mockDatabase(t,
		cursorOf("users", bson.D{{Key: "id", Value: "user-sub"}, {Key: "email", Value: "user@example.com"}}),
		cursorOf("memberships", bson.D{{Key: "organizationId", Value: "org-1"}}, bson.D{{Key: "organizationId", Value: "org-2"}}),
	)
	orgs, err := resolveUserOrgs(context.Background(), "user-sub", "user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(orgs) != 2 || orgs[0] != "org-1" || orgs[1] != "org-2" {
		t.Fatalf("orgs %v", orgs)
	}
	cmds := sent()
	if len(cmds) != 2 || cmds[0].filter["id"] != "user-sub" || cmds[1].collection != "memberships" ||
		cmds[1].filter["userId"] != "user-sub" || cmds[1].filter["status"] != "active" {
		t.Fatalf("commands: %+v", cmds)
	}
	for _, c := range cmds {
		if _, byEmail := c.filter["email"]; byEmail {
			t.Fatalf("a lookup by email: %+v", c)
		}
	}
}
