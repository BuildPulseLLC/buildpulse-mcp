package main

// Which tool surface a /mcp request is served.
//
// A ChatGPT session is served the pinned ChatGPT surface
// (internal/mcpserver/chatgpt_surface.go): the tools and instructions OpenAI
// reviewed for the ChatGPT plugin, whatever the operator's tool switches say.
// Every other session (Claude, Cursor, any other OAuth client, every API
// token) is served the live surface.
//
// "ChatGPT session" means the same thing as for the sandbox grant
// (sandbox_grant.go): an OAuth session whose authorization code was delivered
// to a ChatGPT host. The hosted server wrote that surface on the session when
// it minted the token (mcpSessions.clientSurface), so a request is matched to
// it by the token's hash. A session written before the field existed is
// matched by its client's registered redirect URIs instead.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// surfaceCacheTTL bounds how long a token's surface is remembered. A token's
// surface never changes, so this only bounds memory; an access token lives
// an hour (accessTokenTTL).
const surfaceCacheTTL = 10 * time.Minute

// errSessionNotFound: no mcpSessions row for the token.
var errSessionNotFound = errors.New("no session for token")

// sessionSurfaceRow is what the resolver reads from a session.
type sessionSurfaceRow struct {
	Surface  string
	ClientID string
}

// surfaceResolver answers which surface a bearer token is on.
type surfaceResolver struct {
	// lookup reads the session row for a hashed token; errSessionNotFound
	// when there is none. Defaults to lookupSessionSurface (DocumentDB).
	lookup func(ctx context.Context, hashedToken string) (sessionSurfaceRow, error)
	// clients resolves a client_id to its registration, for sessions that
	// carry no surface. May be nil.
	clients Store

	mu    sync.Mutex
	cache map[string]surfaceCacheEntry
}

type surfaceCacheEntry struct {
	surface string
	expires time.Time
}

func newSurfaceResolver(clients Store) *surfaceResolver {
	return &surfaceResolver{lookup: lookupSessionSurface, clients: clients, cache: map[string]surfaceCacheEntry{}}
}

// surfaceFor returns surfaceChatGPT or surfaceGeneral for token.
//
// A bp_ API token is never a ChatGPT session. Any other token is looked up:
// OAuth access tokens and legacy API tokens are both 40 hex characters, and
// only the first has a session row. When the lookup fails for any reason
// other than "no such row", the answer is the ChatGPT surface: the reviewed
// subset is the safe one to serve while the session cannot be read, and a
// tool call would fail then anyway, since the Platform API reads the same
// rows. That answer is not cached.
func (r *surfaceResolver) surfaceFor(ctx context.Context, token string) string {
	if r == nil || token == "" || strings.HasPrefix(token, "bp_") {
		return surfaceGeneral
	}
	sum := sha256.Sum256([]byte(token))
	hashed := base64.StdEncoding.EncodeToString(sum[:])
	now := time.Now()

	r.mu.Lock()
	if e, ok := r.cache[hashed]; ok && now.Before(e.expires) {
		r.mu.Unlock()
		return e.surface
	}
	r.mu.Unlock()

	surface, err := r.resolve(ctx, hashed)
	if err != nil {
		log.Printf("surface: session lookup failed, serving the ChatGPT surface: %v", err)
		return surfaceChatGPT
	}

	r.mu.Lock()
	if len(r.cache) > 10000 {
		for k, e := range r.cache {
			if !now.Before(e.expires) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) > 10000 {
			r.cache = map[string]surfaceCacheEntry{}
		}
	}
	r.cache[hashed] = surfaceCacheEntry{surface: surface, expires: now.Add(surfaceCacheTTL)}
	r.mu.Unlock()
	return surface
}

func (r *surfaceResolver) resolve(ctx context.Context, hashed string) (string, error) {
	if r.lookup == nil {
		return surfaceGeneral, nil
	}
	row, err := r.lookup(ctx, hashed)
	if errors.Is(err, errSessionNotFound) {
		return surfaceGeneral, nil
	}
	if err != nil {
		return "", err
	}
	switch row.Surface {
	case surfaceChatGPT, surfaceGeneral:
		return row.Surface, nil
	}
	return surfaceOfClient(ctx, r.clients, row.ClientID)
}

// surfaceOfClient is the surface of a registered client: chatgpt when any of
// its redirect URIs is a ChatGPT host. An unknown client is general.
func surfaceOfClient(ctx context.Context, clients Store, clientID string) (string, error) {
	if clients == nil || clientID == "" {
		return surfaceGeneral, nil
	}
	c, err := clients.GetClient(ctx, clientID)
	if errors.Is(err, ErrNotFound) {
		return surfaceGeneral, nil
	}
	if err != nil {
		return "", err
	}
	for _, u := range c.RedirectURIs {
		if clientSurface(u) == surfaceChatGPT {
			return surfaceChatGPT, nil
		}
	}
	return surfaceGeneral, nil
}

// lookupSessionSurface reads clientSurface and clientId of the mcpSessions
// row for a hashed token. Without DocumentDB there are no OAuth sessions
// (persistMCPSession needs it too), so every token is general.
func lookupSessionSurface(ctx context.Context, hashedToken string) (sessionSurfaceRow, error) {
	db := dbDatabase()
	if db == nil {
		return sessionSurfaceRow{}, errSessionNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var doc struct {
		Surface  string `bson:"clientSurface"`
		ClientID string `bson:"clientId"`
	}
	err := db.Collection("mcpSessions").FindOne(ctx, bson.M{"hashedToken": hashedToken},
		options.FindOne().SetProjection(bson.M{"_id": 0, "clientSurface": 1, "clientId": 1})).Decode(&doc)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return sessionSurfaceRow{}, errSessionNotFound
	}
	if err != nil {
		return sessionSurfaceRow{}, err
	}
	return sessionSurfaceRow{Surface: doc.Surface, ClientID: doc.ClientID}, nil
}
