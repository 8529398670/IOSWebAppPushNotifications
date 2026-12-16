package routes

import (
	json "encoding/json"
	io "io"
	os "os"
	http "net/http"
	filepath "path/filepath"
	strings "strings"
	testing "testing"
	fstest "testing/fstest"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	config "ipb/server/config"
	db "ipb/server/db"
	encryption "ipb/server/encryption"
	instances "ipb/server/instances"
	models "ipb/server/models"
	security "ipb/server/security"
	static "ipb/server/static"
)

// TestMain runs this package's tests with a cheap bcrypt: they redeem
// hundreds of login links, and at the real cost that alone takes minutes.
// encryption's own tests keep the real cost.
func TestMain( m *testing.M ) {
	encryption.UseCheapBcryptForTests()
	os.Exit( m.Run() )
}

// What the tests in this package share: an app wired through the real routes,
// and a browser to drive it with. Anything one feature's tests alone use stays
// in that feature's test file, since a project can leave the feature out.

type authFixture struct {
	app   *fiber.App
	store *db.Store
	cfg   *config.Config
	owner *models.User
	alice *models.User
	handlers *Handlers
}

// testInstance opens a server for a test the way main.go does: control.db and
// one instance, whose database is store and whose owner seat is owner.
// AppDir is the test's own folder when cfg does not name one.
func testInstance( t *testing.T , cfg *config.Config ) ( manager *instances.Manager , store *db.Store , owner *models.User ) {
	t.Helper()
	if cfg.AppDir == "" { cfg.AppDir = filepath.Dir( cfg.DatabasePath ) }
	manager , err := instances.Open( cfg )
	if err != nil { t.Fatal( err ) }
	t.Cleanup( func() { manager.Close() } )
	instance , err := manager.Create( "Test" )
	if err != nil { t.Fatal( err ) }
	store , release , err := manager.Acquire( instance.IID )
	if err != nil { t.Fatal( err ) }
	t.Cleanup( release )
	owner_id , err := models.OwnerID( store )
	if err != nil { t.Fatal( err ) }
	if owner , err = models.GetUser( store , owner_id ); err != nil { t.Fatal( err ) }
	return
}

// browser is one cookie jar.
type browser struct {
	fixture *authFixture
	cookie  string
}

func newAuthFixture( t *testing.T ) ( fixture *authFixture ) {
	t.Helper()
	cfg := &config.Config{
		ProjectName:      "Test",
		DatabasePath:     filepath.Join( t.TempDir() , "test.db" ),
		SecretKey:        strings.Repeat( "ab" , 32 ),
		CookieName:       "session",
		APIKeysEnabled:   true,
		PortalEnabled:    true,
		PasswordsEnabled: true,
		TwoFactorEnabled: true,
		InviteLinksEnabled: true,
		Webhooks:         config.WebhooksConfig{ Enabled: true },
		SessionTTL:       time.Hour,
	}
	manager , store , owner := testInstance( t , cfg )
	alice , _ := models.CreateUser( store , "Alice" , models.RoleUser )

	static_server , _ := static.New( fstest.MapFS{ "index.html": { Data: []byte( "index" ) } } )
	settings := config.NewStaticHolder( cfg )
	handlers := New( manager , settings , security.New( manager , settings ) , nil , static_server , "test" )
	app := fiber.New()
	app.Use( checkReplies( t ) )
	handlers.Register( app )
	fixture = &authFixture{ app: app , store: store , cfg: cfg , owner: owner , alice: alice , handlers: handlers }
	return
}

func ( fixture *authFixture ) browser() ( result *browser ) {
	result = &browser{ fixture: fixture }
	return
}

func ( client *browser ) do( t *testing.T , method string , path string , body fiber.Map ) ( status int , reply map[ string ]any ) {
	t.Helper()
	raw , _ := json.Marshal( body )
	request , _ := http.NewRequest( method , path , strings.NewReader( string( raw ) ) )
	request.Header.Set( "Content-Type" , "application/json" )
	if client.cookie != "" {
		request.Header.Set( "Cookie" , client.cookie )
	}
	response , err := client.fixture.app.Test( request , fiber.TestConfig{ Timeout: 10 * time.Second } )
	if err != nil { t.Fatal( err ) }
	for _ , cookie := range response.Cookies() {
		client.cookie = cookie.Name + "=" + cookie.Value
	}
	text , _ := io.ReadAll( response.Body )
	status = response.StatusCode
	json.Unmarshal( text , &reply )
	return
}

func ( client *browser ) post( t *testing.T , path string , body fiber.Map ) ( status int , reply map[ string ]any ) {
	t.Helper()
	status , reply = client.do( t , http.MethodPost , path , body )
	return
}

// send is a POST with the session's csrf token.
func send( t *testing.T , client *browser , path string , body fiber.Map ) ( status int , reply map[ string ]any ) {
	t.Helper()
	body[ "csrf_token" ] = client.csrf( t )
	status , reply = client.post( t , path , body )
	return
}

func ( client *browser ) csrf( t *testing.T ) ( token string ) {
	t.Helper()
	_ , reply := client.do( t , http.MethodGet , "/api/me" , nil )
	token , _ = reply[ "csrf_token" ].( string )
	return
}

func ( client *browser ) signedIn( t *testing.T ) ( result bool ) {
	t.Helper()
	status , _ := client.do( t , http.MethodGet , "/api/me" , nil )
	result = status == 200
	return
}

// withKey calls a route the way a script does: an API key in the
// Authorization header, no cookie and no csrf token.
func ( fixture *authFixture ) withKey( t *testing.T , key string , method string , path string , body fiber.Map ) ( status int , reply map[ string ]any ) {
	t.Helper()
	raw , _ := json.Marshal( body )
	request , _ := http.NewRequest( method , path , strings.NewReader( string( raw ) ) )
	request.Header.Set( "Content-Type" , "application/json" )
	request.Header.Set( "Authorization" , "Bearer " + key )
	response , err := fixture.app.Test( request , fiber.TestConfig{ Timeout: 10 * time.Second } )
	if err != nil { t.Fatal( err ) }
	text , _ := io.ReadAll( response.Body )
	status = response.StatusCode
	json.Unmarshal( text , &reply )
	return
}

// loginWith signs a new browser in through a login path a route handed back,
// reporting whether it worked.
func ( fixture *authFixture ) loginWith( t *testing.T , login_path string ) ( worked bool ) {
	t.Helper()
	status , _ := fixture.browser().post( t , "/api/login" , fiber.Map{ "credential": strings.TrimPrefix( login_path , "/login/" ) } )
	worked = status == fiber.StatusOK
	return
}

func ( fixture *authFixture ) link( t *testing.T , user_id uint64 ) ( credential string ) {
	t.Helper()
	credential , err := models.IssueLoginToken( fixture.store , user_id , time.Hour )
	if err != nil { t.Fatal( err ) }
	return
}

func ( fixture *authFixture ) signIn( t *testing.T , user_id uint64 ) ( client *browser ) {
	t.Helper()
	client = fixture.browser()
	if status , reply := client.post( t , "/api/login" , fiber.Map{ "credential": fixture.link( t , user_id ) } ); status != 200 {
		t.Fatalf( "login link: %d %v" , status , reply )
	}
	return
}

func sessionCookie( t *testing.T , store *db.Store , cfg *config.Config , user_id uint64 ) ( cookie string ) {
	t.Helper()
	login , err := models.IssueLoginToken( store , user_id , time.Hour )
	if err != nil { t.Fatal( err ) }
	signed , err := models.RedeemLoginToken( store , login , models.SignInRules{ SessionTTL: time.Hour } )
	if err != nil { t.Fatal( err ) }
	sealed , _ := encryption.ChaChaEncryptString( encryption.SubKey( cfg.SecretKey , encryption.PurposeCookie ) , signed.SessionCredential )
	cookie = cfg.SessionCookieName() + "=" + sealed
	return
}

// digest stands in for what password.js derives: 43 base64url characters.
func digest( text string ) ( result string ) {
	result = encryption.Sha256Hex( text )[ :43 ]
	return
}

func ( client *browser ) setPassword( t *testing.T , username string , text string , code string ) ( status int , reply map[ string ]any ) {
	t.Helper()
	status , reply = client.post( t , "/api/account/password" , fiber.Map{
		"username": username , "password_digest": digest( text ) , "code": code , "csrf_token": client.csrf( t ) ,
	} )
	return
}

func ( client *browser ) login( t *testing.T , username string , text string ) ( status int , reply map[ string ]any ) {
	t.Helper()
	status , reply = client.post( t , "/api/login/password" , fiber.Map{ "username": username , "password_digest": digest( text ) } )
	return
}

func codeFor( t *testing.T , secret string , offset int64 ) ( code string ) {
	t.Helper()
	code , err := encryption.TOTPCode( secret , uint64( time.Now().Unix()/encryption.TOTPPeriodSeconds+offset ) )
	if err != nil { t.Fatal( err ) }
	return
}

func ( client *browser ) enrol( t *testing.T ) ( secret string , recovery []string ) {
	t.Helper()
	token := client.csrf( t )
	_ , started := client.post( t , "/api/account/two-factor/start" , fiber.Map{ "csrf_token": token } )
	secret = started[ "secret" ].( string )
	status , reply := client.post( t , "/api/account/two-factor/confirm" , fiber.Map{ "code": codeFor( t , secret , 0 ) , "csrf_token": token } )
	if status != 200 { t.Fatalf( "confirm: %d %v" , status , reply ) }
	for _ , code := range reply[ "recovery_codes" ].( []any ) {
		recovery = append( recovery , code.( string ) )
	}
	return
}

func ( fixture *authFixture ) challenge( t *testing.T , user_id uint64 ) ( challenge string ) {
	t.Helper()
	_ , reply := fixture.browser().post( t , "/api/login" , fiber.Map{ "credential": fixture.link( t , user_id ) } )
	challenge , ok := reply[ "challenge" ].( string )
	if ok == false { t.Fatalf( "a login link did not ask for a code: %v" , reply ) }
	return
}

func ( fixture *authFixture ) finish( t *testing.T , challenge string , code string ) ( status int , reply map[ string ]any ) {
	t.Helper()
	status , reply = fixture.browser().post( t , "/api/login/two-factor" , fiber.Map{ "challenge": challenge , "code": code } )
	return
}
