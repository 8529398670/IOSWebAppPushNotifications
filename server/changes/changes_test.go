package changes

import (
	testing "testing"
)

func TestValidTopics( t *testing.T ) {
	for _ , topic := range []string{ "jobs" , "files" , "team_members" , "a1" } {
		if Valid( topic ) == false { t.Errorf( "%q refused" , topic ) }
	}
	for _ , topic := range []string{ "" , "Jobs" , "1jobs" , "jobs\n" , "a,b" , "files/7" , "x" + string( make( []byte , 40 ) ) } {
		if Valid( topic ) { t.Errorf( "%q accepted" , topic ) }
	}
}

func TestParse( t *testing.T ) {
	topics , ok := Parse( "jobs, files,jobs" )
	if ok == false || len( topics ) != 2 || topics[ 0 ] != "jobs" || topics[ 1 ] != "files" {
		t.Fatalf( "%v %v" , topics , ok )
	}
	for _ , list := range []string{ "" , "jobs,,files" , "jobs,Bad" } {
		if _ , ok := Parse( list ); ok { t.Errorf( "%q accepted" , list ) }
	}
	many := "t0"
	for count := 1; count <= MaxTopics; count += 1 { many += ",t" + string( rune( 'a' + count % 26 ) ) + string( rune( 'a' + count / 26 ) ) }
	if _ , ok := Parse( many ); ok { t.Error( "too many topics accepted" ) }
}

func TestANilNotifierTellsNobody( t *testing.T ) {
	var notifier *Notifier
	notifier.Tell( "control" , "jobs" )
	notifier.Close()
}
