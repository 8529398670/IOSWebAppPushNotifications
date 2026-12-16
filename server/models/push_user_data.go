package models

// What a copied, mirrored or moved account leaves behind (see user_data.go).
// Each of these is tied to the instance it was made in: an app's token and a
// person's key name records there, and a device is subscribed with that
// instance's signing keys.
func init() {
	RegisterUserDataNotCopied( "push_apps" , "an app's token belongs to the account that made it: make the app again and give its script the new token" )
	RegisterUserDataNotCopied( "push_groups" , "a group lists other people's accounts" )
	RegisterUserDataNotCopied( "push_devices" , "a phone or browser turns notifications on itself, from the Notifications screen" )
	RegisterUserDataNotCopied( "push_keys" , "each account has its own user key and muted apps" )
	RegisterUserDataNotCopied( "push_inbox" , "messages belong to the account they were sent to" )
}
