package controller

import (
	"fmt"
	"strings"
)

// resolveOfferingIDAlias enforces the v1 freeze convention: offering_id is
// canonical, while instance_type_id is accepted as an equivalent input alias.
// If both are supplied, they must match (case-insensitively).
func resolveOfferingIDAlias(offeringID, instanceTypeID, offeringField, aliasField string) (string, error) {
	a := strings.TrimSpace(offeringID)
	b := strings.TrimSpace(instanceTypeID)
	if a != "" && b != "" && !strings.EqualFold(a, b) {
		return "", fmt.Errorf("%s and %s must match when both are provided", offeringField, aliasField)
	}
	if a != "" {
		return a, nil
	}
	return b, nil
}
