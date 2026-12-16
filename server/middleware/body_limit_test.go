package middleware

import (
	io "io"
	net "net"
	http "net/http"
	strconv "strconv"
	strings "strings"
	testing "testing"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	config "ipb/server/config"
)

func bodyLimitApp( secure_cookies bool ) ( app *fiber.App ) {
	settings := config.NewStaticHolder( &config.Config{ SecureCookies: secure_cookies , RateLimitMax: 100 , RateLimitSignInMax: 100 , RateLimitWindow: time.Minute } )
	app = fiber.New( fiber.Config{ BodyLimit: 16 , ErrorHandler: NewErrorHandler( nil , settings ) } )
	app.Use( RequestID() )
	app.Use( SecurityHeaders( settings ) )
	app.Post( "/api/things" , func( c fiber.Ctx ) error { return c.SendStatus( 204 ) } )
	return
}

// A body over the limit is refused before any middleware runs, so the error
// handler has to give that answer what the middleware would have.
func TestABodyOverTheLimitStillCarriesAReferenceAndTheHeaders( t *testing.T ) {
	app := bodyLimitApp( true )
	// app.Test reports a refused body as an error instead of an answer, so
	// this one goes over a real socket.
	listener , err := net.Listen( "tcp" , "127.0.0.1:0" )
	if err != nil { t.Fatal( err ) }
	go app.Listener( listener , fiber.ListenConfig{ DisableStartupMessage: true } )
	defer app.Shutdown()
	response , err := http.Post( "http://" + listener.Addr().String() + "/api/things" , "application/json" , strings.NewReader( strings.Repeat( "x" , 64 ) ) )
	if err != nil { t.Fatal( err ) }
	defer response.Body.Close()
	body , _ := io.ReadAll( response.Body )
	if response.StatusCode != 413 || strings.Contains( string( body ) , `"request body too large"` ) == false {
		t.Fatalf( "%d %s" , response.StatusCode , body )
	}
	if response.Header.Get( "X-Request-ID" ) == "" { t.Error( "no X-Request-ID" ) }
	if response.Header.Get( "Content-Security-Policy" ) == "" || response.Header.Get( "X-Frame-Options" ) != "DENY" { t.Errorf( "security headers: %v" , response.Header ) }
	if response.Header.Get( "X-Robots-Tag" ) != robotsPolicy { t.Errorf( "X-Robots-Tag %q" , response.Header.Get( "X-Robots-Tag" ) ) }
	if response.Header.Get( "Strict-Transport-Security" ) != hstsPolicy { t.Errorf( "HSTS %q" , response.Header.Get( "Strict-Transport-Security" ) ) }
}

// Behind a proxy that ends TLS the server sees plain http, which is where
// helmet would not send HSTS; server.secure_cookies alone decides.
func TestHSTSFollowsSecureCookiesNotTheScheme( t *testing.T ) {
	for _ , secure := range []bool{ true , false } {
		app := bodyLimitApp( secure )
		request , _ := http.NewRequest( http.MethodPost , "/api/things" , nil )
		response , err := app.Test( request )
		if err != nil { t.Fatal( err ) }
		got := response.Header.Get( "Strict-Transport-Security" )
		if secure && got != "max-age=63072000; includeSubDomains" { t.Errorf( "secure cookies on: %q" , got ) }
		if secure == false && got != "" { t.Errorf( "secure cookies off: %q" , got ) }
	}
}

// streamingApp is wired as main.go wires the body limit: bodies streamed, so
// the import of a transfer bundle may read past the limit, and BodyLimit
// holding every other route to it (spec HTTP-6, AUTH-83).
func streamingApp( t *testing.T ) ( address string ) {
	t.Helper()
	settings := config.NewStaticHolder( &config.Config{ SecureCookies: true , RateLimitMax: 100 , RateLimitSignInMax: 100 , RateLimitWindow: time.Minute } )
	app := fiber.New( fiber.Config{ BodyLimit: 16 , StreamRequestBody: true , DisablePreParseMultipartForm: true , ErrorHandler: NewErrorHandler( nil , settings ) } )
	app.Use( RequestID() )
	app.Use( SecurityHeaders( settings ) )
	app.Use( BodyLimit( 16 ) )
	app.Post( "/api/things" , func( c fiber.Ctx ) error { return c.SendString( strconv.Itoa( len( c.Body() ) ) ) } )
	app.Post( "/api/admin/users/:id/import" , func( c fiber.Ctx ) error {
		read , err := io.Copy( io.Discard , c.Request().BodyStream() )
		if err != nil { return err }
		return c.SendString( strconv.FormatInt( read , 10 ) )
	} )
	listener , err := net.Listen( "tcp" , "127.0.0.1:0" )
	if err != nil { t.Fatal( err ) }
	go app.Listener( listener , fiber.ListenConfig{ DisableStartupMessage: true } )
	t.Cleanup( func() { app.Shutdown() } )
	address = "http://" + listener.Addr().String()
	return
}

func TestOnlyTheBundleImportPassesTheBodyLimit( t *testing.T ) {
	address := streamingApp( t )
	post := func( path string , body io.Reader , length int64 ) ( status int , text string , response *http.Response ) {
		request , _ := http.NewRequest( http.MethodPost , address + path , body )
		request.ContentLength = length
		response , err := http.DefaultClient.Do( request )
		if err != nil { t.Fatal( err ) }
		defer response.Body.Close()
		raw , _ := io.ReadAll( response.Body )
		status , text = response.StatusCode , string( raw )
		return
	}
	big := strings.Repeat( "x" , 4096 )
	// Within the limit, as before.
	if status , text , _ := post( "/api/things" , strings.NewReader( "small" ) , 5 ) ; status != 200 || text != "5" { t.Fatalf( "%d %s" , status , text ) }
	// Over it: by its length, and chunked, read no further than the limit.
	status , text , response := post( "/api/things" , strings.NewReader( big ) , int64( len( big ) ) )
	if status != 413 || strings.Contains( text , `"request body too large"` ) == false || response.Header.Get( "X-Request-ID" ) == "" { t.Fatalf( "by length: %d %s" , status , text ) }
	status , text , _ = post( "/api/things" , io.MultiReader( strings.NewReader( big ) ) , -1 )
	if status != 413 || strings.Contains( text , `"request body too large"` ) == false { t.Fatalf( "chunked: %d %s" , status , text ) }
	// The import reads the whole stream, in any spelling of its path.
	for _ , path := range []string{ "/api/admin/users/3/import" , "/API/Admin/Users/3/Import/" } {
		if status , text , _ = post( path , strings.NewReader( big ) , int64( len( big ) ) ); status != 200 || text != "4096" { t.Fatalf( "%s: %d %s" , path , status , text ) }
		if status , text , _ = post( path , io.MultiReader( strings.NewReader( big ) ) , -1 ); status != 200 || text != "4096" { t.Fatalf( "%s chunked: %d %s" , path , status , text ) }
	}
	// Its neighbours do not.
	if status , _ , _ = post( "/api/admin/users/3/export" , strings.NewReader( big ) , int64( len( big ) ) ); status != 413 { t.Fatalf( "export: %d" , status ) }
}
