package routes

import (
	errors "errors"

	fiber "github.com/gofiber/fiber/v3"

	logs "ipb/server/logs"
	models "ipb/server/models"
	security "ipb/server/security"
)

// groupIDPath is the group a route under /api/groups/{group_id} acts on.
type groupIDPath struct {
	GroupID string `json:"group_id" path:"group_id" jsonschema_description:"The group's id, from GET /api/groups."`
}

func canManageGroup( group *models.PushGroup , actor *security.Actor ) ( result bool ) {
	result = group.OwnerID == actor.User.ID || actor.IsAdmin()
	return
}

type groupMember struct {
	ID          uint64 `json:"id"`
	DisplayName string `json:"display_name"`
}

type groupRow struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Key       string        `json:"key" jsonschema_description:"What a send's user field takes to reach everyone in it. It cannot send by itself."`
	OwnerName string        `json:"owner_name"`
	Members   []groupMember `json:"members"`
	IsMember  bool          `json:"is_member"`
	CanManage bool          `json:"can_manage"`
}

func ( groupRow ) APIName() ( name string ) { name = "Group"; return }

func newGroupRow( group *models.PushGroup , actor *security.Actor , names map[uint64]string ) ( row groupRow ) {
	members := []groupMember{}
	for _ , member := range group.Members {
		members = append( members , groupMember{ ID: member , DisplayName: names[ member ] } )
	}
	row = groupRow{
		ID:        group.ID,
		Name:      group.Name,
		Key:       group.Key,
		OwnerName: names[ group.OwnerID ],
		Members:   members,
		IsMember:  group.HasMember( actor.User.ID ),
		CanManage: canManageGroup( group , actor ),
	}
	return
}

type listGroupsRequest struct {
	Page
	Q string `json:"q,omitempty" query:"q" jsonschema_description:"Keep groups whose name or owner contains this, in any case."`
}

type groupsReply struct {
	Groups []groupRow `json:"groups"`
	Paged
}

// @route("GET /api/groups", summary="Groups",
//     tag="Groups",
//     description="The groups you made or are in, by name, a page at a time; an admin sees them all.",
//     mcp="groups_list", read_only=True,
// )
func ( handlers *Handlers ) listGroups( c fiber.Ctx , in *listGroupsRequest ) ( reply *groupsReply , err error ) {
	actor := security.ActorFrom( c )
	groups , err := models.ListPushGroups( handlers.store( c ) )
	if err != nil { return }
	names , err := handlers.userNames( c )
	if err != nil { return }
	rows := []groupRow{}
	for _ , group := range groups {
		if canManageGroup( group , actor ) || group.HasMember( actor.User.ID ) {
			rows = append( rows , newGroupRow( group , actor , names ) )
		}
	}
	reply = &groupsReply{}
	reply.Groups , reply.Paged = cutPage( matchRows( rows , in.Q , "name" , "owner_name" ) , in.Page )
	return
}

type groupBody struct {
	Name    string   `json:"name"`
	Members []uint64 `json:"members" jsonschema_description:"Account ids. One that is not an account here is left out."`
}

type createdGroupReply struct {
	ID  string `json:"id"`
	Key string `json:"key"`
}

// groupRefusal answers each way a group's change can be refused.
func groupRefusal( cause error ) ( err error ) {
	switch {
	case errors.Is( cause , models.ErrPushGroupGone ):
		err = refuse( fiber.StatusNotFound , "no such group" )
	case errors.Is( cause , models.ErrPushGroupName ):
		err = refuse( fiber.StatusBadRequest , cause.Error() )
	default:
		err = cause
	}
	return
}

// @route("POST /api/groups", summary="Make a group", tag="Groups", access=SESSION_ONLY)
func ( handlers *Handlers ) createGroup( c fiber.Ctx , in *groupBody ) ( reply *createdGroupReply , err error ) {
	group , create_err := models.CreatePushGroup( handlers.store( c ) , security.UserFrom( c ).ID , in.Name , in.Members )
	if create_err != nil {
		err = groupRefusal( create_err )
		return
	}
	handlers.audit( c , logs.KindAdmin , "group created" , fiber.Map{ "group_id": group.ID , "name": group.Name } )
	reply = &createdGroupReply{ ID: group.ID , Key: group.Key }
	return
}

// managedGroup loads a group for someone allowed to change it. Someone else gets
// the same 404 as a group that is not there.
func ( handlers *Handlers ) managedGroup( c fiber.Ctx , group_id string ) ( group *models.PushGroup , err error ) {
	found , get_err := models.GetPushGroup( handlers.store( c ) , group_id )
	if get_err != nil {
		err = groupRefusal( get_err )
		return
	}
	if canManageGroup( found , security.ActorFrom( c ) ) == false {
		err = groupRefusal( models.ErrPushGroupGone )
		return
	}
	group = found
	return
}

type updateGroupRequest struct {
	groupIDPath
	groupBody
}

// @route("POST /api/groups/{group_id}/update", summary="Change a group's name and members",
//     tag="Groups", access=SESSION_ONLY,
// )
func ( handlers *Handlers ) updateGroup( c fiber.Ctx , in *updateGroupRequest ) ( reply *okReply , err error ) {
	group , err := handlers.managedGroup( c , in.GroupID )
	if err != nil { return }
	if update_err := models.UpdatePushGroup( handlers.store( c ) , group.ID , in.Name , in.Members ); update_err != nil {
		err = groupRefusal( update_err )
		return
	}
	handlers.audit( c , logs.KindAdmin , "group changed" , fiber.Map{ "group_id": group.ID } )
	reply = &okReply{ Ok: true }
	return
}

// leaveGroup needs no say-so from whoever made the group.
//
// @route("POST /api/groups/{group_id}/leave", summary="Leave a group",
//     tag="Groups", access=SESSION_ONLY,
// )
func ( handlers *Handlers ) leaveGroup( c fiber.Ctx , in *groupIDPath ) ( reply *okReply , err error ) {
	if leave_err := models.LeavePushGroup( handlers.store( c ) , in.GroupID , security.UserFrom( c ).ID ); leave_err != nil {
		err = groupRefusal( leave_err )
		return
	}
	reply = &okReply{ Ok: true }
	return
}

type groupKeyReply struct {
	Key string `json:"key"`
}

// @route("POST /api/groups/{group_id}/rotate-key", summary="Replace a group's key",
//     tag="Groups", access=SESSION_ONLY,
//     description="The old key stops working at once.",
// )
func ( handlers *Handlers ) rotateGroupKey( c fiber.Ctx , in *groupIDPath ) ( reply *groupKeyReply , err error ) {
	group , err := handlers.managedGroup( c , in.GroupID )
	if err != nil { return }
	key , rotate_err := models.RotatePushGroupKey( handlers.store( c ) , group.ID )
	if rotate_err != nil {
		err = groupRefusal( rotate_err )
		return
	}
	handlers.audit( c , logs.KindAdmin , "group key rotated" , fiber.Map{ "group_id": group.ID } )
	reply = &groupKeyReply{ Key: key }
	return
}

// @route("POST /api/groups/{group_id}/delete", summary="Delete a group",
//     tag="Groups", access=SESSION_ONLY,
// )
func ( handlers *Handlers ) deleteGroup( c fiber.Ctx , in *groupIDPath ) ( reply *okReply , err error ) {
	group , err := handlers.managedGroup( c , in.GroupID )
	if err != nil { return }
	if delete_err := models.DeletePushGroup( handlers.store( c ) , group.ID , security.UserFrom( c ).ID ); delete_err != nil {
		err = groupRefusal( delete_err )
		return
	}
	handlers.audit( c , logs.KindAdmin , "group deleted" , fiber.Map{ "group_id": group.ID } )
	reply = &okReply{ Ok: true }
	return
}

// @route("POST /api/groups/{group_id}/restore", summary="Bring back a deleted group",
//     tag="Groups", access=SESSION_ONLY, errors=(409,),
// )
func ( handlers *Handlers ) restoreGroup( c fiber.Ctx , in *groupIDPath ) ( reply *okReply , err error ) {
	actor := security.ActorFrom( c )
	restore_err := models.RestorePushGroup( handlers.store( c ) , in.GroupID , actor.User.ID , actor.IsAdmin() )
	switch {
	case errors.Is( restore_err , models.ErrPushGroupGone ):
		err = groupRefusal( restore_err )
	case restore_err != nil:
		err = restoreRefusal( restore_err )
	default:
		reply = &okReply{ Ok: true }
	}
	return
}
