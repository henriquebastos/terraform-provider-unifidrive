package client

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// DriveGroupInventory mirrors one entry returned by GET /proxy/drive/api/v1/groups
// (which includes Drive-managed default groups such as "Drive Manager" that may
// not appear in /proxy/users/api/v2/user_groups).
type DriveGroupInventory struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Type            string   `json:"type,omitempty"`
	UserIDs         []string `json:"userIds"`
	MembershipKnown bool     `json:"-"`
}

type driveGroupInventoryWire struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Type    string    `json:"type,omitempty"`
	UserIDs []*string `json:"userIds"`
}

// ListDriveGroups fetches Drive-scoped user groups from
// GET /proxy/drive/api/v1/groups (enveloped collection; session-only).
// Distinguishes an explicit userIds array (even empty []) from an omitted/null
// userIds field via MembershipKnown.
func (c *Client) ListDriveGroups(ctx context.Context) ([]DriveGroupInventory, error) {
	var raw []*driveGroupInventoryWire
	if err := c.callV1(ctx, http.MethodGet, driveGroupsPath, nil, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_drive_groups",
			Message: "Drive groups response missing data array: read rejected",
			Path:    driveGroupsPath,
		}
	}
	out := make([]DriveGroupInventory, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, gp := range raw {
		if gp == nil {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_drive_groups",
				Message: "Drive groups response contains null entry: read rejected",
				Path:    driveGroupsPath,
			}
		}
		if strings.TrimSpace(gp.ID) == "" || strings.TrimSpace(gp.ID) != gp.ID {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_drive_groups",
				Message: "Drive group entry has empty or whitespace-padded id: read rejected",
				Path:    driveGroupsPath,
			}
		}
		if seen[gp.ID] {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_drive_groups",
				Message: fmt.Sprintf("duplicate Drive group id %q: read rejected", sanitizeDiagIdent(gp.ID)),
				Path:    driveGroupsPath,
			}
		}
		seen[gp.ID] = true
		g := DriveGroupInventory{
			ID:      gp.ID,
			Name:    gp.Name,
			Type:    gp.Type,
			UserIDs: []string{},
		}
		if gp.UserIDs != nil {
			g.MembershipKnown = true
			for _, up := range gp.UserIDs {
				if up == nil || strings.TrimSpace(*up) == "" || strings.TrimSpace(*up) != *up {
					return nil, &Error{
						Kind:    KindContractDrift,
						Status:  http.StatusOK,
						Code:    "invalid_drive_groups",
						Message: fmt.Sprintf("Drive group %q contains null, blank, or whitespace-padded userId: read rejected", sanitizeDiagIdent(gp.ID)),
						Path:    driveGroupsPath,
					}
				}
				g.UserIDs = append(g.UserIDs, *up)
			}
		}
		out = append(out, g)
	}
	return out, nil
}
