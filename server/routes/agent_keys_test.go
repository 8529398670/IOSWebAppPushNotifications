package routes

import (
	bytes "bytes"
	json "encoding/json"
	io "io"
	http "net/http"
	strings "strings"
	testing "testing"
	time "time"

	apidoc "ipb/server/apidoc"
	models "ipb/server/models"
)

// Agent keys (spec KEY-31..35, MCP-18): an agent on MCP mints a short-lived
// key for itself and calls the HTTP API with it.

func ( fixture *mcpFixture ) keyCall( t *testing.T , key string , method string , path string , body any ) ( status int , reply map[ string ]any ) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw , _ := json.Marshal( body )
		reader = bytes.NewReader( raw )
	}
	request , _ := http.NewRequest( method , path , reader )
	request.Header.Set( "Content-Type" , "application/json" )
	request.Header.Set( "Authorization" , "Bearer "+key )
	response , err := fixture.app.Test( request )
	if err != nil { t.Fatal( err ) }
	raw , _ := io.ReadAll( response.Body )
	status = response.StatusCode
	json.Unmarshal( raw , &reply )
	return
}

func TestMCPInstructionsPointAtMintAPIKey( t *testing.T ) {
	fixture := newMCPFixture( t )
	_ , reply := fixture.post( t , fixture.user_key , rpc( "initialize" , `{"protocolVersion":"2025-06-18"}` ) )
	text , _ := reply[ "result" ].( map[ string ]any )[ "instructions" ].( string )
	if strings.Contains( text , "mint_api_key" ) == false || strings.Contains( text , "/api/keys/self/revoke" ) == false {
		t.Fatalf( "instructions: %q" , text )
	}
}

func TestAnAgentMintsAKeyThroughMCP( t *testing.T ) {
	fixture := newMCPFixture( t )
	_ , reply := fixture.post( t , fixture.user_key , callTool( "mint_api_key" , `{}` ) )
	failed , text := toolFailed( t , reply )
	if failed { t.Fatalf( "mint_api_key: %s" , text ) }
	var minted map[ string ]any
	json.Unmarshal( []byte( text ) , &minted )
	credential , _ := minted[ "credential" ].( string )
	if credential == "" || minted[ "agent_key" ] != true || minted[ "role" ] != models.RoleUser || minted[ "revoke_url" ] == nil || minted[ "base_url" ] == nil {
		t.Fatalf( "reply: %v" , minted )
	}
	expires , _ := time.Parse( time.RFC3339 , minted[ "expires_at" ].( string ) )
	if until := time.Until( expires ); until > time.Hour || until < 50*time.Minute { t.Fatalf( "expires in %v" , until ) }

	// It works over HTTP, cannot mint its own, and dies when revoked.
	if status , me := fixture.keyCall( t , credential , http.MethodGet , "/api/me" , nil ); status != http.StatusOK { t.Fatalf( "%d %v" , status , me ) }
	if status , refused := fixture.keyCall( t , credential , http.MethodPost , "/api/keys/self/mint" , map[ string ]any{} ); status != http.StatusForbidden || refused[ "code" ] != apidoc.CodeKeyMintingOff {
		t.Fatalf( "an agent key minted: %d %v" , status , refused )
	}
	if status , _ := fixture.keyCall( t , credential , http.MethodPost , "/api/keys/self/revoke" , map[ string ]any{} ); status != http.StatusOK { t.Fatalf( "self revoke: %d" , status ) }
	if status , _ := fixture.keyCall( t , credential , http.MethodGet , "/api/me" , nil ); status != http.StatusUnauthorized { t.Fatalf( "revoked key still works: %d" , status ) }
}

func TestAgentKeysKeepTheirLimits( t *testing.T ) {
	fixture := newMCPFixture( t )
	// Never above the calling key's role, nor past 24 hours.
	if status , reply := fixture.keyCall( t , fixture.user_key , http.MethodPost , "/api/keys/self/mint" , map[ string ]any{ "role": "admin" } ); status != http.StatusBadRequest || reply[ "field" ] != "role" {
		t.Fatalf( "admin from a user key: %d %v" , status , reply )
	}
	if status , _ := fixture.keyCall( t , fixture.user_key , http.MethodPost , "/api/keys/self/mint" , map[ string ]any{ "expires_in_minutes": 1441 } ); status != http.StatusBadRequest {
		t.Fatalf( "25 hours: %d" , status )
	}
	// Five live ones per key.
	children := []string{}
	for index := 0; index < models.AgentKeyMaxPerParent; index += 1 {
		status , reply := fixture.keyCall( t , fixture.admin_key , http.MethodPost , "/api/keys/self/mint" , map[ string ]any{ "role": "viewer" } )
		if status != http.StatusCreated || reply[ "role" ] != models.RoleViewer { t.Fatalf( "%d %v" , status , reply ) }
		children = append( children , reply[ "credential" ].( string ) )
	}
	if status , reply := fixture.keyCall( t , fixture.admin_key , http.MethodPost , "/api/keys/self/mint" , map[ string ]any{} ); status != http.StatusBadRequest {
		t.Fatalf( "a sixth: %d %v" , status , reply )
	}
	// A viewer agent key may revoke itself; revoking the parent ends the rest.
	if status , _ := fixture.keyCall( t , children[ 0 ] , http.MethodPost , "/api/keys/self/revoke" , map[ string ]any{} ); status != http.StatusOK { t.Fatalf( "viewer self revoke: %d" , status ) }
	if status , _ := fixture.keyCall( t , fixture.admin_key , http.MethodPost , "/api/keys/self/revoke" , map[ string ]any{} ); status != http.StatusOK { t.Fatalf( "parent revoke: %d" , status ) }
	if status , _ := fixture.keyCall( t , children[ 1 ] , http.MethodGet , "/api/me" , nil ); status != http.StatusUnauthorized { t.Fatalf( "a child outlived its parent: %d" , status ) }
}
