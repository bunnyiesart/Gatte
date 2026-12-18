package gatteweb

import "net/http"

// Profiles section of the Users tab (design/adr/0069), slot 30 in the
// UsersSection registry (People 10, Roles 20, Profiles 30). It self-registers,
// so adding it edits no shared file and no shell.
//
// Like the Roles section it needs the managing console and the accounts socket
// (design/adr/0054 §3), so its Show is managesAndRoot and every handler gates
// through managed(..., true). Profiles live in the same roles file, so the same
// GetRoles/PutRoles carry them; there is no separate profiles endpoint.
func init() {
	registerUsersSection(UsersSection{
		ID:     "profiles",
		Order:  30,
		Show:   managesAndRoot,
		Render: (*Front).profilesPanelFragment,
	})
	register(Section{
		Mount: func(mux *http.ServeMux, f *Front) {
			mux.HandleFunc("GET /users/profiles/view", f.profilePage)
			mux.HandleFunc("GET /users/profiles/new", f.profileNewPage)
			mux.HandleFunc("POST /users/profiles/add", f.profileNew)
			mux.HandleFunc("POST /users/profiles/edit", f.profilesEdit)
			mux.HandleFunc("GET /users/profiles/delete", f.profileDeleteConfirm)
			mux.HandleFunc("POST /users/profiles/delete", f.profileDelete)
		},
	})
}
