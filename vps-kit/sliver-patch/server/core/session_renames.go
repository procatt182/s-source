package core

/*
	Sliver Implant Framework
	Copyright (C) 2019  Bishop Fox

	This program is free software: you can redistribute it and/or modify
	it under the terms of the GNU General Public License as published by
	the Free Software Foundation, either version 3 of the License, or
	(at your option) any later version.

	This program is distributed in the hope that it will be useful,
	but WITHOUT ANY WARRANTY; without even the implied warranty of
	MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
	GNU General Public License for more details.

	You should have received a copy of the GNU General Public License
	along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

// Persistent session-name overrides.
//
// The implant re-asserts its baked name on every registration (see
// registerSessionHandler), so a plain rename is lost the next time the session
// checks in. This keeps the operator's label keyed by the implant's stable
// registration UUID, mirrored to a small JSON file under the sliver root dir
// so it survives server restarts too.

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"sync"
)

const sessionRenameFile = "session-renames.json"

var (
	sessionRenameMu   sync.Mutex
	sessionRenameMap  = map[string]string{}
	sessionRenamePath string
)

func init() {
	root := os.Getenv("SLIVER_ROOT_DIR")
	if root == "" {
		// Services often run without HOME - fall back to the passwd entry,
		// same resolution as server/assets.GetRootAppDir().
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			root = filepath.Join(home, ".sliver")
		} else if u, err := user.Current(); err == nil {
			root = filepath.Join(u.HomeDir, ".sliver")
		}
	}
	if root == "" {
		return
	}
	sessionRenamePath = filepath.Join(root, sessionRenameFile)
	if data, err := os.ReadFile(sessionRenamePath); err == nil {
		_ = json.Unmarshal(data, &sessionRenameMap)
	}
}

// SetSessionRename persists the operator's label for a session UUID.
func SetSessionRename(sessionUUID, name string) error {
	if sessionUUID == "" {
		return nil
	}
	sessionRenameMu.Lock()
	defer sessionRenameMu.Unlock()
	sessionRenameMap[sessionUUID] = name
	if sessionRenamePath == "" {
		return nil
	}
	data, err := json.MarshalIndent(sessionRenameMap, "", "  ")
	if err != nil {
		return err
	}
	tmp := sessionRenamePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, sessionRenamePath)
}

// SessionRename returns the persisted label for a session UUID, if any.
func SessionRename(sessionUUID string) (string, bool) {
	sessionRenameMu.Lock()
	defer sessionRenameMu.Unlock()
	name, ok := sessionRenameMap[sessionUUID]
	return name, ok
}
