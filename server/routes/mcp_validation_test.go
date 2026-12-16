package routes

import (
	testing "testing"
)

// The checks on a message are the Python template's, so each case here is one
// its protocol.py gives the same answer to.
func TestMCPMessageValidationMatchesPython( t *testing.T ) {
	fixture := newMCPFixture( t )
	cases := []struct {
		name    string
		body    string
		status  int
		code    float64 // 0 for a result
		message string
		id      any
	}{
		{ "id true" , `{"jsonrpc":"2.0","id":true,"method":"ping"}` , 400 , -32600 , "id must be a string or a number" , nil },
		{ "id null" , `{"jsonrpc":"2.0","id":null,"method":"ping"}` , 400 , -32600 , "id must be a string or a number" , nil },
		{ "id fraction" , `{"jsonrpc":"2.0","id":1.5,"method":"ping"}` , 400 , -32600 , "id must be a string or a number" , nil },
		{ "id exponent" , `{"jsonrpc":"2.0","id":1e2,"method":"ping"}` , 400 , -32600 , "id must be a string or a number" , nil },
		{ "id array" , `{"jsonrpc":"2.0","id":[1],"method":"ping"}` , 400 , -32600 , "id must be a string or a number" , nil },
		{ "id object" , `{"jsonrpc":"2.0","id":{},"method":"ping"}` , 400 , -32600 , "id must be a string or a number" , nil },
		{ "id string" , `{"jsonrpc":"2.0","id":"a","method":"ping"}` , 200 , 0 , "" , "a" },
		{ "id integer" , `{"jsonrpc":"2.0","id":-7,"method":"ping"}` , 200 , 0 , "" , float64( -7 ) },
		{ "params string" , `{"jsonrpc":"2.0","id":1,"method":"ping","params":"x"}` , 200 , -32602 , "params must be an object" , float64( 1 ) },
		{ "params array" , `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[1]}` , 200 , -32602 , "params must be an object" , float64( 1 ) },
		{ "params number" , `{"jsonrpc":"2.0","id":1,"method":"nope","params":5}` , 200 , -32602 , "params must be an object" , float64( 1 ) },
		{ "params true" , `{"jsonrpc":"2.0","id":1,"method":"initialize","params":true}` , 200 , -32602 , "params must be an object" , float64( 1 ) },
		{ "params null" , `{"jsonrpc":"2.0","id":1,"method":"ping","params":null}` , 200 , 0 , "" , float64( 1 ) },
		{ "params false" , `{"jsonrpc":"2.0","id":1,"method":"ping","params":false}` , 200 , 0 , "" , float64( 1 ) },
		{ "params zero" , `{"jsonrpc":"2.0","id":1,"method":"ping","params":0}` , 200 , 0 , "" , float64( 1 ) },
		{ "params empty string" , `{"jsonrpc":"2.0","id":1,"method":"ping","params":""}` , 200 , 0 , "" , float64( 1 ) },
		{ "params empty array" , `{"jsonrpc":"2.0","id":1,"method":"ping","params":[ ]}` , 200 , 0 , "" , float64( 1 ) },
		{ "method not a string" , `{"jsonrpc":"2.0","id":3,"method":5}` , 400 , -32600 , "invalid request" , float64( 3 ) },
		{ "method null" , `{"jsonrpc":"2.0","id":3,"method":null}` , 400 , -32600 , "invalid request" , float64( 3 ) },
		{ "wrong version" , `{"jsonrpc":"1.0","id":3,"method":"ping"}` , 400 , -32600 , "invalid request" , float64( 3 ) },
		{ "not an object" , `5` , 400 , -32600 , "invalid request" , nil },
		{ "null body" , `null` , 400 , -32600 , "invalid request" , nil },
		{ "empty method" , `{"jsonrpc":"2.0","id":1,"method":""}` , 200 , -32601 , "method not found: " , float64( 1 ) },
		{ "arguments not an object" , `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope","arguments":"x"}}` , 200 , -32602 , "arguments must be an object" , float64( 1 ) },
		{ "arguments zero" , `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope","arguments":0}}` , 200 , -32602 , "unknown tool: nope" , float64( 1 ) },
		{ "name not a string" , `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":5}}` , 200 , -32602 , "tools/call needs a tool name" , float64( 1 ) },
	}
	for _ , each := range cases {
		status , reply := fixture.post( t , fixture.user_key , each.body )
		if status != each.status { t.Errorf( "%s: status %d, want %d (%v)" , each.name , status , each.status , reply ); continue }
		if each.code == 0 {
			if reply[ "result" ] == nil || reply[ "error" ] != nil { t.Errorf( "%s: %v, want a result" , each.name , reply ) }
		} else {
			failure , _ := reply[ "error" ].( map[ string ]any )
			if failure[ "code" ] != each.code || failure[ "message" ] != each.message { t.Errorf( "%s: %v, want %v %q" , each.name , reply , each.code , each.message ) }
		}
		if reply[ "id" ] != each.id { t.Errorf( "%s: id %v, want %v" , each.name , reply[ "id" ] , each.id ) }
	}
	_ , reply := fixture.post( t , fixture.user_key , `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":5}}` )
	if result , _ := reply[ "result" ].( map[ string ]any ); result[ "protocolVersion" ] != "2025-11-25" { t.Errorf( "a version that is not a string: %v" , reply ) }
}
