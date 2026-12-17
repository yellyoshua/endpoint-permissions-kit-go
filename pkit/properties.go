package pkit

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

var errCircular = errors.New("data contains a circular reference")

type container struct {
	pointer uintptr
	length  int
}

type walk struct {
	patterns  [][]string
	segments  []string
	ancestors map[container]bool
}

func newWalk(data map[string]any, allowed, reserved []string) *walk {
	w := &walk{ancestors: map[container]bool{identify(data): true}}

	for _, path := range allowed {
		w.patterns = append(w.patterns, strings.Split(path, moduleSeparator))
	}

	for _, path := range reserved {
		w.patterns = append(w.patterns, strings.Split(path, moduleSeparator))
	}

	return w
}

func identify(value any) container {
	reflected := reflect.ValueOf(value)

	return container{pointer: reflected.Pointer(), length: reflected.Len()}
}

func deny(data map[string]any, allowed, reserved []string) ([]string, error) {
	w := newWalk(data, allowed, reserved)
	denied := []string{}
	seen := map[string]bool{}

	for _, key := range sortedKeys(data) {
		w.segments = append(w.segments, key)

		if err := w.collectDenied(data[key], &denied, seen); err != nil {
			return nil, err
		}

		w.segments = w.segments[:len(w.segments)-1]
	}

	return denied, nil
}

func crop(data map[string]any, allowed, reserved []string) (map[string]any, error) {
	w := newWalk(data, allowed, reserved)
	cropped := map[string]any{}

	for key, value := range data {
		w.segments = append(w.segments, key)

		value, kept, err := w.cropValue(value)
		if err != nil {
			return nil, err
		}

		w.segments = w.segments[:len(w.segments)-1]

		if kept {
			cropped[key] = value
		}
	}

	return cropped, nil
}

func (w *walk) isAllowed() bool {
	for _, pattern := range w.patterns {
		if len(pattern) != len(w.segments) {
			continue
		}

		match := true

		for index, segment := range pattern {
			if segment != allFields && segment != w.segments[index] {
				match = false

				break
			}
		}

		if match {
			return true
		}
	}

	return false
}

func (w *walk) enter(id container) error {
	if len(w.ancestors) >= maxDepth {
		return fmt.Errorf("data is nested deeper than %d levels", maxDepth)
	}

	w.ancestors[id] = true

	return nil
}

func (w *walk) collectDenied(value any, denied *[]string, seen map[string]bool) error {
	switch typed := value.(type) {
	case []any:
		id := identify(typed)

		if len(typed) == 0 || w.ancestors[id] {
			w.reportLeaf(denied, seen)

			return nil
		}

		if err := w.enter(id); err != nil {
			return err
		}

		for _, item := range typed {
			if err := w.collectDenied(item, denied, seen); err != nil {
				return err
			}
		}

		delete(w.ancestors, id)
	case map[string]any:
		id := identify(typed)

		if len(typed) == 0 || w.ancestors[id] {
			w.reportLeaf(denied, seen)

			return nil
		}

		if err := w.enter(id); err != nil {
			return err
		}

		for _, key := range sortedKeys(typed) {
			w.segments = append(w.segments, key)

			if err := w.collectDenied(typed[key], denied, seen); err != nil {
				return err
			}

			w.segments = w.segments[:len(w.segments)-1]
		}

		delete(w.ancestors, id)
	default:
		w.reportLeaf(denied, seen)
	}

	return nil
}

func (w *walk) reportLeaf(denied *[]string, seen map[string]bool) {
	if w.isAllowed() {
		return
	}

	path := strings.Join(w.segments, moduleSeparator)

	if !seen[path] {
		seen[path] = true
		*denied = append(*denied, path)
	}
}

func (w *walk) cropValue(value any) (any, bool, error) {
	switch typed := value.(type) {
	case []any:
		if len(typed) == 0 {
			return []any{}, w.isAllowed(), nil
		}

		id := identify(typed)

		if w.ancestors[id] {
			return nil, false, errCircular
		}

		if err := w.enter(id); err != nil {
			return nil, false, err
		}

		items := []any{}

		for _, item := range typed {
			cropped, kept, err := w.cropValue(item)
			if err != nil {
				return nil, false, err
			}

			if kept {
				items = append(items, cropped)
			}
		}

		delete(w.ancestors, id)

		return items, len(items) > 0, nil
	case map[string]any:
		if len(typed) == 0 {
			return map[string]any{}, w.isAllowed(), nil
		}

		id := identify(typed)

		if w.ancestors[id] {
			return nil, false, errCircular
		}

		if err := w.enter(id); err != nil {
			return nil, false, err
		}

		cropped := map[string]any{}

		for key, value := range typed {
			w.segments = append(w.segments, key)

			value, kept, err := w.cropValue(value)
			if err != nil {
				return nil, false, err
			}

			w.segments = w.segments[:len(w.segments)-1]

			if kept {
				cropped[key] = value
			}
		}

		delete(w.ancestors, id)

		return cropped, len(cropped) > 0, nil
	}

	return value, w.isAllowed(), nil
}

func sortedKeys(data map[string]any) []string {
	return slices.Sorted(maps.Keys(data))
}
