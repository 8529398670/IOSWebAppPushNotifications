package routes

import (
	http "net/http"
	filepath "path/filepath"
	strings "strings"
	testing "testing"
	fstest "testing/fstest"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	config "ipb/server/config"
	db "ipb/server/db"
	instances "ipb/server/instances"
	models "ipb/server/models"
	security "ipb/server/security"
	static "ipb/server/static"
)

// The Instances screen counts the credentials from before instances that
// were used in the last 30 days, each once however often, and stops counting
// when they are turned off (spec INST-16).
func TestTheInstancesScreenCountsLegacyUse( t *testing.T ) {
	dir := t.TempDir()
	cfg := &config.Config{
		ProjectName:  "Test",
		AppDir:       dir,
		DatabasePath: filepath.Join( dir , config.DatabaseFileName ),
		SecretKey:    strings.Repeat( "ab" , 32 ),
		CookieName:   "session",
		SessionTTL:   time.Hour,
	}

	// A server from before instances, with one browser signed in.
	old , err := db.Open( cfg )
	if err != nil { t.Fatal( err ) }
	claire , _ := models.CreateUser( old , "Claire" , models.RoleAdmin )
	alice , _ := models.CreateUser( old , "Alice" , models.RoleUser )
	if _ , err = models.EnsureOwner( old ); err != nil { t.Fatal( err ) }
	alice_cookie := sessionCookie( t , old , cfg , alice.ID )
	old.Close()

	manager , err := instances.Open( cfg )
	if err != nil { t.Fatal( err ) }
	t.Cleanup( func() { manager.Close() } )
	static_server , _ := static.New( fstest.MapFS{ "index.html": { Data: []byte( "index" ) } } )
	settings := config.NewStaticHolder( cfg )
	handlers := New( manager , settings , security.New( manager , settings ) , nil , static_server , "test" )
	app := fiber.New()
	app.Use( checkReplies( t ) )
	handlers.Register( app )
	fixture := &authFixture{ app: app , cfg: cfg , handlers: handlers }

	link , _ , err := models.IssueLoginLink( manager.Control() , claire.ID , models.OnceLink( time.Hour ) )
	if err != nil { t.Fatal( err ) }
	owner := fixture.browser()
	if status , reply := owner.post( t , "/api/login" , fiber.Map{ "credential": link } ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	used := func() ( count any , present bool ) {
		status , reply := owner.do( t , http.MethodGet , "/api/owner/instances" , nil )
		if status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
		count , present = reply[ "legacy_used_30d" ]
		return
	}
	if count , _ := used(); count != float64( 0 ) { t.Fatalf( "nothing used yet: %v" , count ) }

	browser := &browser{ fixture: fixture , cookie: alice_cookie }
	for range 3 {
		if status , reply := browser.do( t , http.MethodGet , "/api/me" , nil ); status != fiber.StatusOK { t.Fatalf( "the old session stopped working: %d %v" , status , reply ) }
	}
	if count , _ := used(); count != float64( 1 ) { t.Fatalf( "one session used three times is one: %v" , count ) }

	if status , reply := send( t , owner , "/api/owner/instances/legacy-credentials/end" , fiber.Map{} ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	if count , present := used(); present { t.Fatalf( "a count after they were turned off: %v" , count ) }
}
