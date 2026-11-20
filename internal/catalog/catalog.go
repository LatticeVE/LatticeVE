package catalog

import (
	"context"
	"errors"
	"time"
)

var ErrConflict = errors.New("catalog conflict")
var ErrNotFound = errors.New("catalog resource not found")
var ErrForbidden = errors.New("catalog operation forbidden")

type Zone struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	State       string    `json:"state"`
	CreatedAt   time.Time `json:"created_at"`
}

type Zones interface {
	ListZones(context.Context) ([]Zone, error)
	CreateZone(context.Context, string, string) (Zone, error)
}

type Project struct {
	ID        string    `json:"id"`
	AccountID string    `json:"account_id"`
	Name      string    `json:"name"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
}

type Account struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
}

type Principal struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
	Type    string `json:"type"`
}

type Member struct {
	ID            string `json:"id"`
	Issuer        string `json:"issuer"`
	Subject       string `json:"subject"`
	PrincipalType string `json:"principal_type"`
	Role          string `json:"role"`
}

type Memberships interface {
	ListMemberships(context.Context, string, string) ([]Member, error)
	SetMembership(context.Context, string, string, Principal, Principal, string) (Member, error)
	RevokeMembership(context.Context, string, string, Principal, string) error
}

type Accounts interface {
	CreateAccount(context.Context, string) (Account, error)
}

type Projects interface {
	ListForPrincipal(context.Context, string, string) ([]Project, error)
	CreateProject(context.Context, string, string, map[string]int64) (Project, error)
}
