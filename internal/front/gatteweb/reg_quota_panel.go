package gatteweb

// Quota section of the Users tab (design/adr/0071), slot 40 in the UsersSection
// registry (People 10, Roles 20, Profiles 30, Quota 40). It self-registers, so
// adding it edits no shared file and no shell.
//
// Unlike People/Roles/Profiles it reads through the OPERATOR socket, not the
// accounts socket: GET /v1/quota is served on opSock (internal/admin/adminhttp),
// and f.op is the operator client every console holds. So it has no Show gate --
// it renders for every operator console, including one started without
// -manage-users. It is read-only: changing a limit is a config edit and a
// reload, never a form (design/adr/0030, 0057, 0071).
func init() {
	registerUsersSection(UsersSection{
		ID:     "quota",
		Order:  40,
		Render: (*Front).quotaPanelFragment,
	})
}
