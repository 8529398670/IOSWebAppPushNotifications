package routes

import (
	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	instances "ipb/server/instances"
	models "ipb/server/models"
)

// What the owner set for the request's instance (spec INST-32): its limits,
// with the container's defaults filling the gaps, and its sign-in overrides.
// A request in control, or bound to nothing, has neither.
func ( handlers *Handlers ) instanceRules( c fiber.Ctx ) ( limits instances.Limits , overrides instances.AuthOverrides ) {
	instance , ok := handlers.Guard.Instance( c )
	if ok == false { return }
	limits , overrides = instance.Effective( handlers.cfg().Instances ) , instance.AuthOverrides
	return
}

// accountRoom refuses a new account in an instance at its max_accounts. The
// seat is not counted: it is the owner's, not the instance's.
func ( handlers *Handlers ) accountRoom( c fiber.Ctx ) ( err error ) {
	limits , _ := handlers.instanceRules( c )
	if limits.MaxAccounts == 0 { return }
	users , err := models.ListUsers( handlers.store( c ) )
	if err != nil { return }
	count := 0
	for _ , user := range users {
		if user.IsSeat() == false { count += 1 }
	}
	if count >= limits.MaxAccounts {
		err = refuse( fiber.StatusConflict , "this instance has as many accounts as it may" ).coded( apidoc.CodeInstanceFull )
	}
	return
}

// storageRoom refuses an upload that would take the instance past its
// storage_bytes.
func ( handlers *Handlers ) storageRoom( c fiber.Ctx , size int64 ) ( err error ) {
	limits , _ := handlers.instanceRules( c )
	if limits.StorageBytes == 0 { return }
	used , err := models.StorageUsed( handlers.store( c ) , 0 )
	if err != nil { return }
	if used + size > limits.StorageBytes {
		err = refuse( fiber.StatusRequestEntityTooLarge , "this instance has no room left for that file" ).coded( apidoc.CodeInstanceQuota )
	}
	return
}

// passwordsOff is true when the owner switched passwords off for the
// request's instance.
func ( handlers *Handlers ) passwordsOff( c fiber.Ctx ) ( result bool ) {
	_ , overrides := handlers.instanceRules( c )
	result = overrides.PasswordsOff
	return
}

// inviteLinksOff is true when the owner switched invite links off for the
// request's instance.
func ( handlers *Handlers ) inviteLinksOff( c fiber.Ctx ) ( result bool ) {
	_ , overrides := handlers.instanceRules( c )
	result = overrides.InviteLinksOff
	return
}

// overrideRefusal is the answer to a sign-in feature the owner switched off
// for this instance: what the same feature switched off in config.yaml gets.
func overrideRefusal() ( err error ) {
	err = refuse( fiber.StatusNotFound , "not found" ).coded( apidoc.CodeNotFound )
	return
}
