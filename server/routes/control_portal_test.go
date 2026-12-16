package routes

import (
	fmt "fmt"
	io "io"
	http "net/http"
	strings "strings"
	testing "testing"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	db "ipb/server/db"
	models "ipb/server/models"
)

// controlPortal connects ProjectPortal in control and has its control key
// make an instance, answering the control key, the new instance, its store,
// the portal's key inside it and the first instance admin's id.
type controlPortalSetup struct {
	fixture     *authFixture
	owner       *browser
	controlKey  string
	iid         string
	store       *db.Store
	portalKey   string
	portalID    uint64
	adminUserID uint64
}

func newControlPortal( t *testing.T ) ( setup *controlPortalSetup ) {
	t.Helper()
	fixture := newAuthFixture( t )
	owner , _ := controlOwner( t , fixture )
	fixture.cfg.Instances.OwnerTwoFactorRequired = false
	status , connected := send( t , owner , "/api/owner/portal/connect" , fiber.Map{ "days": 30 } )
	if status != fiber.StatusCreated { t.Fatalf( "connect in control: %d %v" , status , connected ) }
	setup = &controlPortalSetup{ fixture: fixture , owner: owner , controlKey: connected[ "credential" ].( string ) }
	status , created := fixture.withKey( t , setup.controlKey , http.MethodPost , "/api/owner/instances" , fiber.Map{ "name": "Family" } )
	if status != fiber.StatusCreated { t.Fatalf( "create: %d %v" , status , created ) }
	setup.iid = created[ "iid" ].( string )
	setup.adminUserID = uint64( created[ "admin_user_id" ].( float64 ) )
	portal := created[ "portal_key" ].( map[ string ]any )
	setup.portalKey = portal[ "credential" ].( string )
	store , release , err := fixture.handlers.Instances.Acquire( setup.iid )
	if err != nil { t.Fatal( err ) }
	t.Cleanup( release )
	setup.store = store
	accounts , err := models.PortalAccounts( store )
	if err != nil || len( accounts ) != 1 { t.Fatalf( "portal accounts in the new instance: %v %v" , accounts , err ) }
	setup.portalID = accounts[ 0 ].User.ID
	return
}

// The service account a control key makes inside a new instance is marked as
// made by control, and starts with owner_sign_in on: the owner, as the seat,
// can be signed into it from the portal at once (INST-33).
func TestTheControlMadePortalSignsTheOwnerIn( t *testing.T ) {
	setup := newControlPortal( t )
	portal , err := models.GetUser( setup.store , setup.portalID )
	if err != nil { t.Fatal( err ) }
	if portal.MadeByControl == false || portal.SignsInOwner == false { t.Fatalf( "the control-made account: made_by_control %v, signs_in_owner %v" , portal.MadeByControl , portal.SignsInOwner ) }
	status , reply := setup.fixture.withKey( t , setup.portalKey , http.MethodPost , "/api/portal/owner-login-link" , fiber.Map{} )
	if status != fiber.StatusOK || setup.fixture.loginWith( t , reply[ "login_path" ].( string ) ) == false { t.Fatalf( "owner sign-in through the control-made account: %d %v" , status , reply ) }

	// An account Connect makes keeps today's default: off until the owner says.
	seat_id , _ := models.OwnerID( setup.store )
	_ , _ , connected , err := models.ConnectPortal( setup.store , seat_id , "Other portal" , time.Hour )
	if err != nil { t.Fatal( err ) }
	if connected.SignsInOwner || connected.MadeByControl { t.Fatalf( "a Connect-made account: signs_in_owner %v, made_by_control %v" , connected.SignsInOwner , connected.MadeByControl ) }
}

// instance_admin_sign_in: the control-made portal account may reissue an
// instance admin's login link, again and again (INST-26). Nothing else on the
// ladder moves.
func TestTheControlMadePortalReissuesInstanceAdminLinks( t *testing.T ) {
	setup := newControlPortal( t )
	fixture := setup.fixture
	status , me := fixture.withKey( t , setup.portalKey , http.MethodGet , "/api/me" , nil )
	if status != fiber.StatusOK || strings.Contains( fmt.Sprint( me[ "capabilities" ] ) , "instance_admin_sign_in" ) == false { t.Fatalf( "capabilities: %d %v" , status , me[ "capabilities" ] ) }

	reissue := fmt.Sprintf( "/api/admin/users/%d/reissue-login" , setup.adminUserID )
	for round := 1; round <= 2; round++ {
		status , reply := fixture.withKey( t , setup.portalKey , http.MethodPost , reissue , fiber.Map{} )
		if status != fiber.StatusOK { t.Fatalf( "reissue %d: %d %v" , round , status , reply ) }
		if fixture.loginWith( t , reply[ "login_path" ].( string ) ) == false { t.Fatalf( "reissued link %d does not sign in" , round ) }
	}

	// Everything else on an instance admin stays the seat's.
	user := fmt.Sprintf( "/api/admin/users/%d" , setup.adminUserID )
	for path , body := range map[ string ]fiber.Map{
		"/role":             { "role": "admin" },
		"/disabled":         { "disabled": true },
		"/revoke-access":    {},
		"/reset-two-factor": {},
		"/delete":           {},
		"/expiry":           { "expires_at": time.Now().Add( time.Hour ).UTC().Format( time.RFC3339 ) },
		"/rename":           { "display_name": "Renamed" },
	} {
		status , reply := fixture.withKey( t , setup.portalKey , http.MethodPost , user + path , body )
		if status != fiber.StatusForbidden || reply[ "code" ] != "owner_required" { t.Errorf( "the portal on an instance admin's %s: %d %v" , path , status , reply ) }
	}
	admin , _ := models.GetUser( setup.store , setup.adminUserID )
	if admin.Role != models.RoleInstanceAdmin || admin.Disabled() { t.Fatalf( "the instance admin changed: %+v" , admin ) }

	// No other caller gets it: a Connect-made service account, an admin, or
	// another instance admin.
	seat_id , _ := models.OwnerID( setup.store )
	other_key , _ , _ , err := models.ConnectPortal( setup.store , seat_id , "Other portal" , time.Hour )
	if err != nil { t.Fatal( err ) }
	admin_account , _ := models.CreateUser( setup.store , "An admin" , models.RoleAdmin )
	admin_key , _ , err := models.IssueAPIKey( setup.store , admin_account.ID , "admin" , models.RoleAdmin , time.Hour )
	if err != nil { t.Fatal( err ) }
	peer , _ := models.CreateUser( setup.store , "Peer" , models.RoleAdmin )
	if _ , err = models.SetUserRole( setup.store , peer.ID , seat_id , models.RoleInstanceAdmin ); err != nil { t.Fatal( err ) }
	peer_key , _ , err := models.IssueAPIKey( setup.store , peer.ID , "peer" , models.RoleAdmin , time.Hour )
	if err != nil { t.Fatal( err ) }
	for label , key := range map[ string ]string{ "a Connect-made service account": other_key , "an admin": admin_key , "another instance admin": peer_key } {
		status , reply := fixture.withKey( t , key , http.MethodPost , reissue , fiber.Map{} )
		if status != fiber.StatusForbidden || reply[ "code" ] != "owner_required" { t.Errorf( "%s reissued an instance admin's link: %d %v" , label , status , reply ) }
	}

	// A disabled control-made account loses it with everything else.
	if err = models.SetUserDisabled( setup.store , setup.portalID , true ); err != nil { t.Fatal( err ) }
	if status , _ := fixture.withKey( t , setup.portalKey , http.MethodPost , reissue , fiber.Map{} ); status == fiber.StatusOK { t.Fatalf( "a disabled portal account reissued a link" ) }
}

// A control key renames an instance, and appoints or removes its instance
// admins: the portal needs both after moving an app instance to another
// group (INST-33). It never appoints a service account.
func TestAControlKeyRenamesAndAppoints( t *testing.T ) {
	setup := newControlPortal( t )
	fixture := setup.fixture
	base := "/api/owner/instances/" + setup.iid
	if status , reply := fixture.withKey( t , setup.controlKey , http.MethodPost , base + "/rename" , fiber.Map{ "name": "School" } ); status != fiber.StatusOK { t.Fatalf( "rename: %d %v" , status , reply ) }
	if instance , _ := fixture.handlers.Instances.Get( setup.iid ); instance.Name != "School" { t.Fatalf( "the name is %q" , instance.Name ) }

	newcomer , _ := models.CreateUser( setup.store , "Newcomer" , models.RoleUser )
	if status , reply := fixture.withKey( t , setup.controlKey , http.MethodPost , base + "/admins" , fiber.Map{ "user_id": newcomer.ID , "on": true } ); status != fiber.StatusOK { t.Fatalf( "appoint: %d %v" , status , reply ) }
	if found , _ := models.GetUser( setup.store , newcomer.ID ); found.Role != models.RoleInstanceAdmin { t.Fatalf( "appointed: role %s" , found.Role ) }
	if status , reply := fixture.withKey( t , setup.controlKey , http.MethodPost , base + "/admins" , fiber.Map{ "user_id": setup.adminUserID , "on": false } ); status != fiber.StatusOK { t.Fatalf( "remove: %d %v" , status , reply ) }
	if found , _ := models.GetUser( setup.store , setup.adminUserID ); found.Role != models.RoleAdmin { t.Fatalf( "removed: role %s" , found.Role ) }
	if status , reply := fixture.withKey( t , setup.controlKey , http.MethodPost , base + "/admins" , fiber.Map{ "user_id": setup.portalID , "on": true } ); status != fiber.StatusForbidden { t.Fatalf( "the portal's own account appointed: %d %v" , status , reply ) }
	if status , _ := fixture.withKey( t , setup.controlKey , http.MethodPost , "/api/owner/instances/AAAAAAAAAAAA/rename" , fiber.Map{ "name": "X" } ); status != fiber.StatusNotFound { t.Fatalf( "rename an unknown instance: %d" , status ) }
	// The key inside the instance still reaches none of it.
	if status , _ := fixture.withKey( t , setup.portalKey , http.MethodPost , base + "/rename" , fiber.Map{ "name": "X" } ); status != fiber.StatusNotFound { t.Fatalf( "the instance key renamed: %d" , status ) }
}

// A 503 instance_offline that a handler states reaches the caller as a 503
// with Retry-After, not as the generic 500 (INST-38).
func TestAnOfflineInstanceAnswers503ToControl( t *testing.T ) {
	setup := newControlPortal( t )
	fixture := setup.fixture
	if err := fixture.handlers.Instances.SetOffline( setup.iid , true ); err != nil { t.Fatal( err ) }
	defer fixture.handlers.Instances.SetOffline( setup.iid , false )
	request , _ := http.NewRequest( http.MethodPost , "/api/owner/instances/" + setup.iid + "/admins" , strings.NewReader( fmt.Sprintf( `{"user_id": %d, "on": true}` , setup.adminUserID ) ) )
	request.Header.Set( "Content-Type" , "application/json" )
	request.Header.Set( "Authorization" , "Bearer " + setup.controlKey )
	response , err := fixture.app.Test( request , fiber.TestConfig{ Timeout: 10 * time.Second } )
	if err != nil { t.Fatal( err ) }
	raw , _ := io.ReadAll( response.Body )
	if response.StatusCode != fiber.StatusServiceUnavailable || strings.Contains( string( raw ) , `"instance_offline"` ) == false { t.Fatalf( "offline: %d %s" , response.StatusCode , raw ) }
	if response.Header.Get( fiber.HeaderRetryAfter ) == "" { t.Fatalf( "no Retry-After" ) }
}
