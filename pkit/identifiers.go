package pkit

import "strings"

const (
	allFields        = "*"
	moduleSeparator  = "."
	idSeparator      = "::"
	requiredName     = "required"
	globalHookMarker = "*"
	maxDepth         = 1000
)

type reference struct {
	id     string
	role   string
	module string
	name   string
}

func buildID(role, modulePath, name string) string {
	return role + idSeparator + modulePath + idSeparator + name
}

func parseID(value string) (reference, bool) {
	parts := strings.Split(value, idSeparator)

	if len(parts) != 3 {
		return reference{}, false
	}

	role, modulePath, name := parts[0], parts[1], parts[2]

	if !validLabel(role) || !validLabel(name) || !validModulePath(modulePath) {
		return reference{}, false
	}

	return reference{id: value, role: role, module: modulePath, name: name}, true
}

func validLabel(label string) bool {
	return label != "" && label != globalHookMarker && !strings.Contains(label, ":") && strings.TrimSpace(label) == label
}

func validSegment(segment string) bool {
	return segment != "" && !strings.Contains(segment, moduleSeparator) && !strings.Contains(segment, ":") && strings.TrimSpace(segment) == segment
}

func validModulePath(modulePath string) bool {
	for _, segment := range strings.Split(modulePath, moduleSeparator) {
		if !validSegment(segment) {
			return false
		}
	}

	return true
}
