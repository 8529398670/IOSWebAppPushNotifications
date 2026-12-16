package routes

import (
	json "encoding/json"
	fmt "fmt"
	http "net/http"
	strings "strings"
	testing "testing"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	db "ipb/server/db"
	instances "ipb/server/instances"
	models "ipb/server/models"
)

// controlOwner makes the container owner in control.db and signs a browser
// in as them.
func controlOwner( t *testing.T , fixture *authFixture ) ( client *browser , owner *models.User ) {
	t.Helper()
	control := fixture.handlers.Instances.Control()
	owner , err := models.CreateUser( control , "Claire" , models.RoleAdmin )
	if err != nil { t.Fatal( err ) }
	if owner_id , _ := models.OwnerID( control ); owner_id != owner.ID { t.Fatalf( "control's first admin is not its owner" ) }
	credential , _ , err := models.IssueLoginLink( control , owner.ID , models.OnceLink( time.Hour ) )
	if err != nil { t.Fatal( err ) }
	if strings.HasPrefix( credential , instances.ControlScope + "." ) == false { t.Fatalf( "a control link is not scoped c: %s" , credential ) }
	client = fixture.browser()
	if status , reply := client.post( t , "/api/login" , fiber.Map{ "credential": credential } ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	return
}

func mustJSON( t *testing.T , value any ) ( text string ) {
	t.Helper()
	raw , err := json.Marshal( value )
	if err != nil { t.Fatal( err ) }
	text = string( raw )
	return
}

// secondInstance makes another instance with one account whose name is a
// canary: no answer to anyone in the first instance may ever hold it.
func secondInstance( t *testing.T , fixture *authFixture ) ( instance instances.Instance , store *db.Store , canary string ) {
	t.Helper()
	instance , err := fixture.handlers.Instances.Create( "Other" )
	if err != nil { t.Fatal( err ) }
	store , release , err := fixture.handlers.Instances.Acquire( instance.IID )
	if err != nil { t.Fatal( err ) }
	t.Cleanup( release )
	canary = "CANARY-" + instance.IID
	if _ , err = models.CreateUser( store , canary , models.RoleAdmin ); err != nil { t.Fatal( err ) }
	return
}

func TestTheInstancesScreenIsControlsAlone( t *testing.T ) {
	fixture := newAuthFixture( t )
	claire , _ := controlOwner( t , fixture )
	status , reply := claire.do( t , http.MethodGet , "/api/owner/instances" , nil )
	if status != fiber.StatusOK || len( reply[ "instances" ].( []any ) ) != 1 { t.Fatalf( "%d %v" , status , reply ) }

	// The seat is the owner inside its instance, and still sees nothing of
	// the others; an instance admin even less.
	seat := fixture.signIn( t , fixture.owner.ID )
	if status , _ = seat.do( t , http.MethodGet , "/api/owner/instances" , nil ); status != fiber.StatusNotFound { t.Fatalf( "the seat listed instances: %d" , status ) }
	pia , _ := models.CreateUser( fixture.store , "Pia" , models.RoleAdmin )
	if _ , err := models.SetUserRole( fixture.store , pia.ID , 0 , models.RoleInstanceAdmin ); err != nil { t.Fatal( err ) }
	if status , _ = fixture.signIn( t , pia.ID ).do( t , http.MethodGet , "/api/owner/instances" , nil ); status != fiber.StatusNotFound { t.Fatalf( "an instance admin listed instances: %d" , status ) }
}

// Control reaches the owner's own screens and nothing of any instance
// (spec INST-8).
func TestControlReachesNoInstanceRoute( t *testing.T ) {
	fixture := newAuthFixture( t )
	claire , _ := controlOwner( t , fixture )
	for _ , path := range []string{ "/api/admin/users" , "/api/team" , "/api/admin/invite-links" } {
		if status , _ := claire.do( t , http.MethodGet , path , nil ); status != fiber.StatusNotFound { t.Errorf( "%s from control: %d" , path , status ) }
	}
	if status , me := claire.do( t , http.MethodGet , "/api/me" , nil ); status != fiber.StatusOK || me[ "owner" ] != true { t.Fatalf( "%d %v" , status , me ) }
}

func TestASecondInstanceNeedsTheOwnersTwoFactor( t *testing.T ) {
	fixture := newAuthFixture( t )
	claire , _ := controlOwner( t , fixture )
	fixture.cfg.Instances.OwnerTwoFactorRequired = true
	if status , reply := send( t , claire , "/api/owner/instances" , fiber.Map{ "name": "North" } ); status != fiber.StatusForbidden || reply[ "code" ] != "two_factor_needed" || strings.Contains( fmt.Sprint( reply ) , "Settings" ) { t.Fatalf( "%d %v" , status , reply ) }
	// With two-factor switched off the owner cannot turn it on, so the refusal says where to switch it on.
	fixture.cfg.TwoFactorEnabled = false
	if status , reply := send( t , claire , "/api/owner/instances" , fiber.Map{ "name": "North" } ); status != fiber.StatusForbidden || !strings.Contains( fmt.Sprint( reply ) , "switch two_factor on in Settings" ) { t.Fatalf( "two-factor off: %d %v" , status , reply ) }
	fixture.cfg.TwoFactorEnabled = true
	fixture.cfg.Instances.OwnerTwoFactorRequired = false
	status , reply := send( t , claire , "/api/owner/instances" , fiber.Map{ "name": "North" , "admin_name": "Nadia" } )
	if status != fiber.StatusCreated { t.Fatalf( "%d %v" , status , reply ) }
	iid := reply[ "iid" ].( string )
	// The first instance admin's link signs them in to the new instance only.
	nadia := fixture.browser()
	credential := strings.TrimPrefix( reply[ "login_path" ].( string ) , "/login/" )
	if strings.HasPrefix( credential , iid + "." ) == false { t.Fatalf( "not scoped to the new instance: %s" , credential ) }
	if status , reply = nadia.post( t , "/api/login" , fiber.Map{ "credential": credential } ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	if _ , me := nadia.do( t , http.MethodGet , "/api/me" , nil ); me[ "account_role" ] != models.RoleInstanceAdmin { t.Fatalf( "%v" , me ) }
	_ , users := nadia.do( t , http.MethodGet , "/api/admin/users" , nil )
	for _ , item := range users[ "users" ].( []any ) {
		if item.( map[ string ]any )[ "display_name" ] == "Alice" { t.Fatal( "the new instance sees the first one's accounts" ) }
	}
}

// The owner moves between control and an instance by hand-off links, and
// each move ends the session it left (spec INST-22).
func TestTheOwnerEntersAnInstanceAndComesBack( t *testing.T ) {
	fixture := newAuthFixture( t )
	claire , _ := controlOwner( t , fixture )
	iid := fixture.store.Scope()
	status , reply := send( t , claire , "/api/owner/instances/" + iid + "/enter" , fiber.Map{} )
	if status != fiber.StatusOK || reply[ "max_uses" ] != float64( 1 ) { t.Fatalf( "%d %v" , status , reply ) }
	left := claire.cookie
	if status , reply = claire.post( t , "/api/login" , fiber.Map{ "credential": strings.TrimPrefix( reply[ "login_path" ].( string ) , "/login/" ) } ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	if _ , me := claire.do( t , http.MethodGet , "/api/me" , nil ); me[ "kind" ] != models.KindOwner || me[ "id" ] != float64( fixture.owner.ID ) { t.Fatalf( "not the seat: %v" , me ) }
	old := &browser{ fixture: fixture , cookie: left }
	if old.signedIn( t ) { t.Fatal( "the control session outlived the hand-off" ) }

	// And back.
	status , reply = send( t , claire , "/api/owner/control" , fiber.Map{} )
	if status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	if status , reply = claire.post( t , "/api/login" , fiber.Map{ "credential": strings.TrimPrefix( reply[ "login_path" ].( string ) , "/login/" ) } ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	if status , _ = claire.do( t , http.MethodGet , "/api/owner/instances" , nil ); status != fiber.StatusOK { t.Fatalf( "not back in control: %d" , status ) }

	// Nobody but the seat may ask for the way back.
	if status , _ = send( t , fixture.signIn( t , fixture.alice.ID ) , "/api/owner/control" , fiber.Map{} ); status != fiber.StatusNotFound { t.Fatalf( "alice: %d" , status ) }
}

// Nothing anyone in one instance can call shows another instance's data.
func TestAnInstanceNeverSeesAnother( t *testing.T ) {
	fixture := newAuthFixture( t )
	other , other_store , canary := secondInstance( t , fixture )
	seat := fixture.signIn( t , fixture.owner.ID )
	for _ , path := range []string{ "/api/admin/users" , "/api/team" , "/api/me" , "/api/admin/storage" , "/api/account/sessions" } {
		_ , reply := seat.do( t , http.MethodGet , path , nil )
		if strings.Contains( mustJSON( t , reply ) , canary ) { t.Errorf( "%s shows the other instance: %v" , path , reply ) }
	}
	for id := 1 ; id <= 4 ; id++ {
		_ , reply := seat.do( t , http.MethodGet , "/api/admin/users/" + idText( uint64( id ) ) + "/sessions" , nil )
		if strings.Contains( mustJSON( t , reply ) , canary ) { t.Errorf( "user %d: %v" , id , reply ) }
	}

	// A link from the other instance, or one of ours relabelled as theirs,
	// signs nobody in here or there.
	link , _ , err := models.IssueLoginLink( fixture.store , fixture.alice.ID , models.OnceLink( time.Hour ) )
	if err != nil { t.Fatal( err ) }
	relabelled := other.IID + strings.TrimPrefix( link , fixture.store.Scope() )
	if status , reply := fixture.browser().post( t , "/api/login" , fiber.Map{ "credential": relabelled } ); status != fiber.StatusBadRequest { t.Fatalf( "%d %v" , status , reply ) }
	if users , _ := models.ListUsers( other_store ); len( users ) != 2 { t.Fatalf( "the other instance changed: %d accounts" , len( users ) ) }
}

// A scope that does not exist answers exactly like a wrong secret.
func TestAnUnknownInstanceLooksLikeAWrongLink( t *testing.T ) {
	fixture := newAuthFixture( t )
	link , _ , _ := models.IssueLoginLink( fixture.store , fixture.alice.ID , models.OnceLink( time.Hour ) )
	wrong_secret := link[ :strings.LastIndex( link , "." ) + 1 ] + strings.Repeat( "A" , len( link ) - strings.LastIndex( link , "." ) - 1 )
	unknown := instances.NewIID() + strings.TrimPrefix( link , fixture.store.Scope() )
	status_a , reply_a := fixture.browser().post( t , "/api/login" , fiber.Map{ "credential": wrong_secret } )
	status_b , reply_b := fixture.browser().post( t , "/api/login" , fiber.Map{ "credential": unknown } )
	if status_a != status_b || mustJSON( t , reply_a ) != mustJSON( t , reply_b ) { t.Fatalf( "%d %v / %d %v" , status_a , reply_a , status_b , reply_b ) }
}

// The sign-in page's salt for a made-up instance is a stand-in: shaped like a
// real one and the same each time (spec INST-19).
func TestTheSignInPageCannotTellRealInstancesFromMadeUpOnes( t *testing.T ) {
	fixture := newAuthFixture( t )
	fixture.cfg.PasswordsEnabled = true
	secondInstance( t , fixture ) // two instances: no hint means no instance
	salt := func( scope string ) ( value string ) {
		client := &browser{ fixture: fixture , cookie: "instance_hint=" + scope }
		_ , reply := client.do( t , http.MethodGet , "/api/login/options" , nil )
		value , _ = reply[ "salt" ].( string )
		return
	}
	real_salt , made_up := salt( fixture.store.Scope() ) , instances.NewIID()
	fake := salt( made_up )
	if real_salt == "" || len( fake ) != len( real_salt ) || fake == real_salt { t.Fatalf( "%q %q" , real_salt , fake ) }
	if salt( made_up ) != fake { t.Fatal( "the stand-in salt changes" ) }

	// Passwords switched off for the real one: it answers like a made-up one.
	if err := fixture.handlers.Instances.SetAuthOverrides( fixture.store.Scope() , instances.AuthOverrides{ PasswordsOff: true } ); err != nil { t.Fatal( err ) }
	if off := salt( fixture.store.Scope() ); off == real_salt || len( off ) != len( real_salt ) { t.Fatalf( "%q" , off ) }
}

// Guess limits count per instance: account ids repeat across instances.
func TestGuessLimitsArePerInstance( t *testing.T ) {
	fixture := newAuthFixture( t )
	other , _ , _ := secondInstance( t , fixture )
	ours := models.ScopedID{ Scope: fixture.store.Scope() , ID: 2 }
	theirs := models.ScopedID{ Scope: other.IID , ID: 2 }
	for range models.AttemptMaxFailures + 1 {
		if fixture.handlers.Codes.Reserve( ours ) { fixture.handlers.Codes.Settle( ours , models.AttemptFailed ) }
	}
	if fixture.handlers.Codes.Reserve( theirs ) == false { t.Fatal( "locking out an account locked out the same id in another instance" ) }
}

// An instance at its max_accounts takes no more; the seat does not count.
func TestAnInstanceStopsAtItsAccountLimit( t *testing.T ) {
	fixture := newAuthFixture( t )
	users , _ := models.ListUsers( fixture.store )
	if err := fixture.handlers.Instances.SetLimits( fixture.store.Scope() , instances.Limits{ MaxAccounts: len( users ) - 1 } ); err != nil { t.Fatal( err ) }
	status , reply := send( t , fixture.signIn( t , fixture.owner.ID ) , "/api/admin/users" , fiber.Map{ "display_name": "Zed" , "role": "user" } )
	if status != fiber.StatusConflict || reply[ "code" ] != "instance_full" { t.Fatalf( "%d %v" , status , reply ) }
	if err := fixture.handlers.Instances.SetLimits( fixture.store.Scope() , instances.Limits{ MaxAccounts: len( users ) } ); err != nil { t.Fatal( err ) }
	if status , reply = send( t , fixture.signIn( t , fixture.owner.ID ) , "/api/admin/users" , fiber.Map{ "display_name": "Zed" , "role": "user" } ); status != fiber.StatusCreated { t.Fatalf( "%d %v" , status , reply ) }
}

// An instance with invite links switched off makes none, and its old links
// answer like bad ones.
func TestInviteLinksSwitchedOffForOneInstance( t *testing.T ) {
	fixture := newAuthFixture( t )
	owner := fixture.signIn( t , fixture.owner.ID )
	status , reply := send( t , owner , "/api/admin/invite-links" , fiber.Map{ "label": "club" , "max_uses": 5 , "days": 7 } )
	if status != fiber.StatusCreated { t.Fatalf( "%d %v" , status , reply ) }
	credential := strings.TrimPrefix( reply[ "join_path" ].( string ) , "/join/" )
	if err := fixture.handlers.Instances.SetAuthOverrides( fixture.store.Scope() , instances.AuthOverrides{ InviteLinksOff: true } ); err != nil { t.Fatal( err ) }
	if status , _ = send( t , owner , "/api/admin/invite-links" , fiber.Map{ "label": "again" , "max_uses": 5 , "days": 7 } ); status != fiber.StatusNotFound { t.Fatalf( "made a link: %d" , status ) }
	bad , _ := fixture.browser().post( t , "/api/join/create" , fiber.Map{ "credential": credential[ :len( credential ) - 2 ] + "AA" , "display_name": "Zed" } )
	off , _ := fixture.browser().post( t , "/api/join/create" , fiber.Map{ "credential": credential , "display_name": "Zed" } )
	if off != bad { t.Fatalf( "a switched-off link answers %d, a bad one %d" , off , bad ) }
}

// An instance past its requests_per_minute waits; control does not.
func TestAnInstanceHasARequestBudget( t *testing.T ) {
	fixture := newAuthFixture( t )
	claire , _ := controlOwner( t , fixture )
	alice := fixture.signIn( t , fixture.alice.ID )
	if err := fixture.handlers.Instances.SetLimits( fixture.store.Scope() , instances.Limits{ RequestsPerMinute: 3 } ); err != nil { t.Fatal( err ) }
	statuses := []int{}
	for range 4 {
		status , _ := alice.do( t , http.MethodGet , "/api/me" , nil )
		statuses = append( statuses , status )
	}
	if statuses[ 2 ] != fiber.StatusOK || statuses[ 3 ] != fiber.StatusTooManyRequests { t.Fatalf( "%v" , statuses ) }
	if status , _ := claire.do( t , http.MethodGet , "/api/owner/instances" , nil ); status != fiber.StatusOK { t.Fatalf( "control was held to the instance's budget: %d" , status ) }
}

// ProjectPortal's control key lists, creates and renames instances, appoints
// their instance admins, and gets a key of its own inside each one it
// creates; everything else on the Instances screen stays the owner's
// session's (spec INST-33).
func TestAControlKeyListsCreatesRenamesAndAppointsOnly( t *testing.T ) {
	fixture := newAuthFixture( t )
	claire , owner := controlOwner( t , fixture )
	fixture.cfg.Instances.OwnerTwoFactorRequired = false
	status , connected := send( t , claire , "/api/owner/portal/connect" , fiber.Map{ "days": 30 } )
	if status != fiber.StatusCreated { t.Fatalf( "connect in control: %d %v" , status , connected ) }
	key := connected[ "credential" ].( string )
	if strings.HasPrefix( key , instances.ControlScope + "." ) == false { t.Fatalf( "not a control key: %s" , key ) }

	if status , reply := fixture.withKey( t , key , http.MethodGet , "/api/owner/instances" , nil ); status != fiber.StatusOK || len( reply[ "instances" ].( []any ) ) != 1 { t.Fatalf( "list: %d %v" , status , reply ) }
	status , created := fixture.withKey( t , key , http.MethodPost , "/api/owner/instances" , fiber.Map{ "name": "North" } )
	if status != fiber.StatusCreated { t.Fatalf( "create: %d %v" , status , created ) }
	iid := created[ "iid" ].( string )
	portal , ok := created[ "portal_key" ].( map[ string ]any )
	if ok == false { t.Fatalf( "no portal_key: %v" , created ) }
	inner := portal[ "credential" ].( string )
	if strings.HasPrefix( inner , iid + "." ) == false { t.Fatalf( "the portal key is not the new instance's: %s" , inner ) }
	status , me := fixture.withKey( t , inner , http.MethodGet , "/api/me" , nil )
	if status != fiber.StatusOK || me[ "scope" ] != iid || me[ "kind" ] != "service" || me[ "role" ] != models.RoleAdmin { t.Fatalf( "the portal key in the instance: %d %v" , status , me ) }
	if status , _ = fixture.withKey( t , inner , http.MethodGet , "/api/admin/users" , nil ); status != fiber.StatusOK { t.Fatalf( "the portal key runs accounts in its instance: %d" , status ) }
	if status , _ = fixture.withKey( t , inner , http.MethodGet , "/api/owner/instances" , nil ); status != fiber.StatusNotFound { t.Fatalf( "an instance key listed instances: %d" , status ) }

	// The rest stays the owner's session's alone, but renaming and appointing
	// instance admins (control_portal_test.go).
	for _ , path := range []string{ "/archive" , "/limits" , "/auth-overrides" , "/enter" , "/export" } {
		if status , _ = fixture.withKey( t , key , http.MethodPost , "/api/owner/instances/" + iid + path , fiber.Map{ "name": "X" } ); status != fiber.StatusNotFound { t.Errorf( "the control key on %s: %d" , path , status ) }
	}
	for _ , path := range []string{ "/api/owner/storage" , "/api/owner/instances/" + iid + "/accounts" , "/api/admin/users" } {
		if status , _ = fixture.withKey( t , key , http.MethodGet , path , nil ); status != fiber.StatusNotFound { t.Errorf( "the control key on %s: %d" , path , status ) }
	}

	// The owner's own key in control is not a service account's: it lists
	// nothing either.
	own , _ , err := models.IssueAPIKey( fixture.handlers.Instances.Control() , owner.ID , "mine" , models.RoleAdmin , time.Hour )
	if err != nil { t.Fatal( err ) }
	if status , _ = fixture.withKey( t , own , http.MethodGet , "/api/owner/instances" , nil ); status != fiber.StatusNotFound { t.Fatalf( "the owner's own key listed instances: %d" , status ) }
}

// Connecting the portal in control, and a second instance made by its key,
// both wait for the owner's two-factor (spec INST-23).
func TestAControlKeyWaitsForTheOwnersTwoFactor( t *testing.T ) {
	fixture := newAuthFixture( t )
	claire , _ := controlOwner( t , fixture )
	fixture.cfg.Instances.OwnerTwoFactorRequired = true
	if status , reply := send( t , claire , "/api/owner/portal/connect" , fiber.Map{ "days": 30 } ); status != fiber.StatusForbidden || reply[ "code" ] != "two_factor_needed" { t.Fatalf( "connect without two-factor: %d %v" , status , reply ) }
	fixture.cfg.Instances.OwnerTwoFactorRequired = false
	_ , connected := send( t , claire , "/api/owner/portal/connect" , fiber.Map{ "days": 30 } )
	fixture.cfg.Instances.OwnerTwoFactorRequired = true
	if status , reply := fixture.withKey( t , connected[ "credential" ].( string ) , http.MethodPost , "/api/owner/instances" , fiber.Map{ "name": "North" } ); status != fiber.StatusForbidden || reply[ "code" ] != "two_factor_needed" { t.Fatalf( "a key's second instance without the owner's two-factor: %d %v" , status , reply ) }
	// Inside an instance, Connect is as before instances: no two-factor asked.
	if status , reply := send( t , fixture.signIn( t , fixture.owner.ID ) , "/api/owner/portal/connect" , fiber.Map{ "days": 30 } ); status != fiber.StatusCreated { t.Fatalf( "connect as the seat: %d %v" , status , reply ) }
}

