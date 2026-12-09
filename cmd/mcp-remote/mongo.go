package main

// DocumentDB client for the hosted MCP server. Used by the OAuth
// callback to (a) look up Cognito users in the `users` collection,
// (b) enumerate their `memberships` to discover accessible orgs,
// and (c) persist `mcpSessions` records that platform-api's auth
// middleware reads on every tool call.
//
// The MCP itself doesn't query analytics collections — those still
// go through platform-api's HTTP surface. DocumentDB access here is
// scoped narrowly to user-identity / session-issuance concerns.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// dbClient is initialized once at startup. nil if MONGODB_URI is
// not set — in which case the OAuth callback path degrades to
// returning a token that won't authenticate against platform-api.
// This keeps the OAuth scaffold functional locally / in dev without
// requiring DocumentDB access.
var dbClient *mongo.Client

// initMongo dials DocumentDB and pings to verify. On any failure
// (missing URI, network, auth) we log and continue without DB —
// callers check dbClient != nil before using it.
func initMongo(ctx context.Context) {
	uri := os.Getenv("MONGODB_URI")
	if uri == "" {
		log.Printf("MONGODB_URI not set; OAuth-minted tokens will NOT be persisted in mcpSessions")
		return
	}

	opts := options.Client().ApplyURI(uri).
		// Same tuning the platform-api uses — see
		// platform-api/internal/mongodb/client.go.
		SetServerSelectionTimeout(5 * time.Second).
		SetConnectTimeout(10 * time.Second).
		SetRetryWrites(false) // DocumentDB 5.0 doesn't support retryWrites

	c, err := mongo.Connect(opts)
	if err != nil {
		log.Printf("failed to connect to DocumentDB: %v (mcpSessions disabled)", err)
		return
	}

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := c.Ping(pingCtx, nil); err != nil {
		log.Printf("DocumentDB ping failed: %v (mcpSessions disabled)", err)
		_ = c.Disconnect(context.Background())
		return
	}

	dbClient = c
	log.Printf("connected to DocumentDB (mcpSessions enabled)")
}

// dbDatabase returns the right `production` / `development` database
// per the ENVIRONMENT env var, matching the rest of the BuildPulse stack.
func dbDatabase() *mongo.Database {
	if dbClient == nil {
		return nil
	}
	env := os.Getenv("ENVIRONMENT")
	if env == "" {
		env = "development"
	}
	return dbClient.Database(env)
}

// resolveUserOrgs looks up the Cognito user in the `users` collection
// by `id` (which the cognito-lambdas pre-sign-up trigger sets to the
// Cognito sub) and returns the UUIDs of every NON-SANDBOX organization
// they are an active member of.
//
// Returns a non-nil empty slice for users who have no qualifying
// memberships (so callers can distinguish "user exists but no org"
// from "user not found / DB unavailable" via the error).
func resolveUserOrgs(ctx context.Context, cognitoSub, cognitoEmail string) ([]string, error) {
	db := dbDatabase()
	if db == nil {
		return nil, errors.New("DocumentDB not configured")
	}

	// Verify the user record exists. We don't strictly need fields from
	// it for the session mapping, but the existence check protects
	// against minting sessions for users who haven't run through
	// pre-sign-up yet.
	userID, err := findUserID(ctx, db, cognitoSub)
	if err != nil {
		return nil, err
	}

	// Enumerate memberships. Filter:
	//   - userId == user.id (UUID)
	//   - status == "active"
	//   - sandbox is not true
	cursor, err := db.Collection("memberships").Find(ctx, bson.M{
		"userId": userID,
		"status": "active",
		"sandbox": bson.M{
			"$ne": true,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("memberships query: %w", err)
	}
	defer cursor.Close(ctx)

	orgIDs := make([]string, 0, 4)
	for cursor.Next(ctx) {
		var m struct {
			OrganizationID string `bson:"organizationId"`
		}
		if err := cursor.Decode(&m); err != nil {
			continue
		}
		if m.OrganizationID != "" {
			orgIDs = append(orgIDs, m.OrganizationID)
		}
	}
	return orgIDs, nil
}

// findUserID returns users.id for the Cognito user, by subject only. There
// used to be a second lookup by email for users whose record was not keyed
// by their subject yet. No sign-in reaches here without one that is: the
// pre-token-generation trigger upserts the record under the subject before
// Cognito issues any token. What the email lookup could still do was match a
// different person's record, because an email address in an ID token is not
// proof of owning it unless email_verified says so, and nothing here checked
// that. (cognitoEmail stays in the callers' signatures for their log lines.)
func findUserID(ctx context.Context, db *mongo.Database, cognitoSub string) (string, error) {
	var user struct {
		ID string `bson:"id"`
	}
	if err := db.Collection("users").FindOne(ctx, bson.M{"id": cognitoSub}).Decode(&user); err != nil {
		return "", fmt.Errorf("no user record for sub=%s: %w", cognitoSub, err)
	}
	return user.ID, nil
}

// sandboxGrantRoles are the membership roles that may authorize sandbox
// spending for an organization: the roles that may create an API token with
// the sandbox:write scope in the app.
var sandboxGrantRoles = []string{"owner", "admin"}

// resolveSandboxOrgs returns the organizations the Cognito user may charge
// sandboxes to: an active, non-sandbox membership with the owner or admin
// role, with the organization's name for the consent screen. Sorted by name
// so the screen is stable.
func resolveSandboxOrgs(ctx context.Context, cognitoSub, cognitoEmail string) ([]sandboxOrg, error) {
	db := dbDatabase()
	if db == nil {
		return nil, errors.New("DocumentDB not configured")
	}
	userID, err := findUserID(ctx, db, cognitoSub)
	if err != nil {
		return nil, err
	}
	cursor, err := db.Collection("memberships").Find(ctx, bson.M{
		"userId":  userID,
		"status":  "active",
		"role":    bson.M{"$in": sandboxGrantRoles},
		"sandbox": bson.M{"$ne": true},
	})
	if err != nil {
		return nil, fmt.Errorf("memberships query: %w", err)
	}
	defer cursor.Close(ctx)
	ids := make([]string, 0, 4)
	for cursor.Next(ctx) {
		var m struct {
			OrganizationID string `bson:"organizationId"`
		}
		if err := cursor.Decode(&m); err != nil {
			continue
		}
		if m.OrganizationID != "" {
			ids = append(ids, m.OrganizationID)
		}
	}
	if len(ids) == 0 {
		return []sandboxOrg{}, nil
	}
	orgCursor, err := db.Collection("organizations").Find(ctx, bson.M{"id": bson.M{"$in": ids}},
		options.Find().SetProjection(bson.M{"_id": 0, "id": 1, "name": 1}))
	if err != nil {
		return nil, fmt.Errorf("organizations query: %w", err)
	}
	defer orgCursor.Close(ctx)
	out := make([]sandboxOrg, 0, len(ids))
	for orgCursor.Next(ctx) {
		var o struct {
			ID   string `bson:"id"`
			Name string `bson:"name"`
		}
		if err := orgCursor.Decode(&o); err != nil || o.ID == "" {
			continue
		}
		if o.Name == "" {
			o.Name = o.ID
		}
		out = append(out, sandboxOrg{ID: o.ID, Name: o.Name})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// persistMCPSession writes a session record that platform-api's
// auth middleware will accept. The token is hashed before storage
// (same scheme as apiTokens: base64(sha256(token))) — the plaintext
// never lives at rest.
//
// sess.Scopes are the OAuth scopes the person approved for this session,
// stored as the `scopes` array. A session with the sandbox grant also has
// sandbox:write in it and carries `sandboxOrganizationId` (sessionDocument);
// the Platform API admits it on the sandbox routes only with both. Every
// other session has neither and stays read-only there.
func persistMCPSession(ctx context.Context, plaintextToken string, sess mcpSession, ttl time.Duration) error {
	db := dbDatabase()
	if db == nil {
		return errors.New("DocumentDB not configured")
	}

	sum := sha256.Sum256([]byte(plaintextToken))
	hashed := base64.StdEncoding.EncodeToString(sum[:])

	if _, err := db.Collection("mcpSessions").InsertOne(ctx, sessionDocument(hashed, sess, time.Now(), ttl)); err != nil {
		return fmt.Errorf("insert mcpSession: %w", err)
	}
	return nil
}

// sessionDocument is the mcpSessions row for one access token. The sandbox
// fields are written only for a session that holds the grant, and only when
// the organization charged is one of the session's own organizations: a
// grant for an organization the user is not a member of is never stored.
func sessionDocument(hashedToken string, sess mcpSession, now time.Time, ttl time.Duration) bson.M {
	doc := bson.M{
		"hashedToken":     hashedToken,
		"organizationIds": sess.OrganizationIDs,
		"cognitoSub":      sess.UserSubject,
		"cognitoEmail":    sess.UserEmail,
		"createdAt":       now,
		"expiresAt":       now.Add(ttl),
	}
	if sess.ClientID != "" {
		doc["clientId"] = sess.ClientID
	}
	if sess.Surface != "" {
		doc["clientSurface"] = sess.Surface
	}
	scopes := make([]string, 0, len(sess.Scopes)+1)
	for _, sc := range sess.Scopes {
		if sc != sandboxScope {
			scopes = append(scopes, sc)
		}
	}
	if len(scopes) == 0 {
		scopes = append(scopes, defaultScope)
	}
	if sess.SandboxOrgID != "" && contains(sess.OrganizationIDs, sess.SandboxOrgID) {
		scopes = append(scopes, sandboxScope)
		doc["sandboxOrganizationId"] = sess.SandboxOrgID
	}
	doc["scopes"] = scopes
	return doc
}

// deleteMCPSession removes the DocumentDB row for this access token so
// platform-api 401s immediately (RFC 7009 /oauth/revoke). No-op when
// DocumentDB is not configured or the token was never persisted.
func deleteMCPSession(ctx context.Context, plaintextToken string) {
	db := dbDatabase()
	if db == nil || plaintextToken == "" {
		return
	}
	sum := sha256.Sum256([]byte(plaintextToken))
	hashed := base64.StdEncoding.EncodeToString(sum[:])
	if _, err := db.Collection("mcpSessions").DeleteOne(ctx, bson.M{"hashedToken": hashed}); err != nil {
		log.Printf("deleteMCPSession: %v", err)
	}
}
