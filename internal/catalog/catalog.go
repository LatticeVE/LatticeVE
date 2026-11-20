package catalog

import (
	"context"
	"errors"
	"time"
)

var ErrConflict = errors.New("catalog conflict")
var ErrNotFound = errors.New("catalog resource not found")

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

type Accounts interface {
	CreateAccount(context.Context, string) (Account, error)
}

type Projects interface {
	ListForPrincipal(context.Context, string, string) ([]Project, error)
	CreateProject(context.Context, string, string, map[string]int64) (Project, error)
}
