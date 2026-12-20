package cb2oauth

import (
	"slices"
	"strings"
)

// scopeNames gives the names in a scope text, each once.
func scopeNames(text string) []string {
	names := []string{}
	for _, name := range strings.Split(text, " ") {
		if name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// narrowScope gives what the old token has, cut to what the service allows.
// Asked names have to be among them.
func narrowScope(has []string, asked string, allowed []string) (string, error) {
	possible := slices.DeleteFunc(slices.Clone(has), func(name string) bool {
		return allowed != nil && !slices.Contains(allowed, name)
	})
	if asked == "" {
		return strings.Join(possible, " "), nil
	}
	names := scopeNames(asked)
	for _, name := range names {
		if !slices.Contains(possible, name) {
			return "", &Error{Code: "invalid_scope", Reason: "scope"}
		}
	}
	return strings.Join(names, " "), nil
}
