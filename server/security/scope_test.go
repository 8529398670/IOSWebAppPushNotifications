package security

import (
	testing "testing"
	unsafe "unsafe"
)

// A scope outlives the request it came in with, whose memory is used again.
func TestScopeIsACopy( t *testing.T ) {
	memory := []byte( "c.key.secret" )
	scope , ok := ScopeOf( unsafe.String( &memory[ 0 ] , len( memory ) ) )
	if !ok || scope != "c" { t.Fatalf( "scope %q %v" , scope , ok ) }
	copy( memory , "xxxxxxxxxxxx" )
	if scope != "c" { t.Errorf( "the scope changed to %q with the request's memory" , scope ) }
}
