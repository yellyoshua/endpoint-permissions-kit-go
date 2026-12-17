package pkit_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/yellyoshua/endpoint-permissions-kit-go/pkit"
)

const (
	validateSource = "staff::source::all"
	validateOther  = "staff::other::all"
)

type validateGraph struct {
	kit                   *pkit.Kit
	staff                 *pkit.Role
	target, source, other *pkit.NameBuilder
}

func validateSetupGraph() *validateGraph {
	kit := pkit.New(pkit.Config{})

	return &validateGraph{
		kit:    kit,
		staff:  kit.Role("staff"),
		target: kit.Module("target").Name("all"),
		source: kit.Module("source").Name("all"),
		other:  kit.Module("other").Name("all"),
	}
}

func (g *validateGraph) validate(action string, data map[string]any, permissions ...string) (map[string]any, error) {
	return g.kit.Validate(context.Background(), pkit.Request{Action: action, Method: pkit.Find, Role: "staff", Permissions: pkit.Permissions(permissions...), Data: data})
}

func validateRun(kit *pkit.Kit, method pkit.Method, role string, data, scope map[string]any, permissions ...string) (map[string]any, error) {
	return kit.Validate(context.Background(), pkit.Request{Action: "inventory.items", Method: method, Role: role, Permissions: pkit.Permissions(permissions...), Data: data, Scope: scope})
}

func validateItems(kit *pkit.Kit) *pkit.ModuleBuilder {
	return kit.Module("inventory").Module("items")
}

func validateRecord(log *[]string, label string) pkit.HookFunc {
	return func(context.Context, pkit.HookRequest) error {
		*log = append(*log, label)

		return nil
	}
}

func validateHookErrors(t *testing.T, err error) []*pkit.Error {
	t.Helper()

	var parts []error

	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		parts = joined.Unwrap()
	} else {
		parts = []error{err}
	}

	out := make([]*pkit.Error, 0, len(parts))

	for _, part := range parts {
		var failure *pkit.Error

		if !errors.As(part, &failure) || failure.Code != pkit.ErrHookFailed.Code {
			t.Fatalf("want HOOK_ERROR, got %v", part)
		}

		out = append(out, failure)
	}

	return out
}

func validateSame(a, b map[string]any) bool {
	return reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer()
}

func TestValidateGrantsPreferDirectAssignment(t *testing.T) {
	g := validateSetupGraph()

	g.target.Role(g.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}})
	g.source.Role(g.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})
	g.target.GrantTo(validateSource).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id", "name")})

	_, err := g.validate("target", map[string]any{"id": 1, "name": "x"}, validateSource)
	expectOK(t, err)

	_, err = g.validate("target", map[string]any{"id": 1, "name": "x"}, validateSource, "staff::target::all")
	expectFields(t, err, "name")
}

func TestValidateGrantUnionRunsHooksOnce(t *testing.T) {
	g := validateSetupGraph()
	var executed []string
	var captured []pkit.PermissionSet

	g.target.Role(g.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}})
	g.source.Role(g.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})
	g.other.Role(g.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})
	g.target.GrantTo(validateOther).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("name", "extra")})
	g.target.GrantTo(validateSource).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id", "name")})
	g.target.Hook(pkit.Find, validateRecord(&executed, "name"))
	g.target.Role(g.staff).Hook(pkit.Find, validateRecord(&executed, "staff"))
	g.target.Role(g.staff).Hook(pkit.Find, func(_ context.Context, req pkit.HookRequest) error {
		captured = append(captured, req.Permissions)

		return nil
	})

	data := map[string]any{"name": "x", "extra": true, "id": 1}
	got, err := g.validate("target", data, validateOther, validateSource)
	expectOK(t, err)

	if !reflect.DeepEqual(got, data) {
		t.Fatalf("data: %v", got)
	}

	if !slices.Equal(executed, []string{"name", "staff"}) {
		t.Fatalf("hooks: %v", executed)
	}

	if ids := slices.Collect(captured[0].All()); !slices.Equal(ids, []string{validateOther, validateSource}) {
		t.Fatalf("permissions: %v", ids)
	}

	_, err = g.validate("target", map[string]any{"other": 1}, validateOther, validateSource)
	expectFields(t, err, "other")
}

func TestValidateEnablesOnlyDeclaredMethods(t *testing.T) {
	inv := setupInventory(t)

	_, err := validateRun(inv.kit, pkit.Update, "staff", map[string]any{"id": 1}, nil, staffReports)
	expectCode(t, err, pkit.ErrMethodDisabled)

	data := map[string]any{"id": 1, "name": "Item"}
	got, err := validateRun(inv.kit, pkit.Update, "staff", data, nil, staffItemsUpdateOnly)
	expectOK(t, err)

	if !reflect.DeepEqual(got, data) {
		t.Fatalf("data: %v", got)
	}
}

func TestValidateKeepsNamesIndependent(t *testing.T) {
	inv := setupInventory(t)

	_, err := validateRun(inv.kit, pkit.Update, "staff", map[string]any{"assetId": "a"}, nil, staffItemsUpdateOnly)
	expectOK(t, err)

	_, err = validateRun(inv.kit, pkit.Update, "staff", map[string]any{"assetId": "a"}, nil, staffItemsAll)
	expectFields(t, err, "assetId")
}

func TestValidateEmptyListAndDuplicates(t *testing.T) {
	inv := setupInventory(t)
	var executed []string

	validateItems(inv.kit).Name("all").Role(inv.staff).Hook(pkit.Find, validateRecord(&executed, "staff"))

	_, err := validateRun(inv.kit, pkit.Find, "staff", nil, nil)
	expectCode(t, err, pkit.ErrPermissionNotAssigned)

	_, err = validateRun(inv.kit, pkit.Find, "staff", map[string]any{"id": 1, "name": "x", "assetId": "a"}, nil, staffReports, staffReports)
	expectOK(t, err)

	if !slices.Equal(executed, []string{"staff"}) {
		t.Fatalf("hooks: %v", executed)
	}
}

func TestValidateDisabledDirectBeatsGrant(t *testing.T) {
	g := validateSetupGraph()

	g.target.Role(g.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: false, Fields: pkit.Fields("id")}})
	g.source.Role(g.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})
	g.target.GrantTo(validateSource).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})

	_, err := g.validate("target", nil, validateSource, "staff::target::all")
	expectCode(t, err, pkit.ErrMethodDisabled)

	_, err = g.validate("target", map[string]any{"id": 1}, validateSource)
	expectOK(t, err)
}

func TestValidateGrantFromDisabledSource(t *testing.T) {
	g := validateSetupGraph()

	g.target.Role(g.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}})
	g.source.Role(g.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: false, Fields: pkit.Fields()}})
	g.target.GrantTo(validateSource).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})

	_, err := g.validate("target", map[string]any{"id": 1}, validateSource)
	expectOK(t, err)

	_, err = g.validate("source", nil, validateSource)
	expectCode(t, err, pkit.ErrMethodDisabled)
}

func TestValidateGrantsStopAtOneHop(t *testing.T) {
	g := validateSetupGraph()

	g.target.Role(g.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}})
	g.source.Role(g.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}})
	g.other.Role(g.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}})
	g.target.GrantTo(validateSource).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})
	g.source.GrantTo(validateOther).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})

	_, err := g.validate("source", map[string]any{"id": 1}, validateOther)
	expectOK(t, err)

	_, err = g.validate("target", nil, validateOther)
	expectCode(t, err, pkit.ErrPermissionNotAssigned)
}

func TestValidateHookScopes(t *testing.T) {
	inv := setupInventory(t)
	items := validateItems(inv.kit)
	all, updateOnly := items.Name("all"), items.Name("update-only")
	reports := inv.kit.Module("inventory").Module("reports").Name("all")
	var executed []string

	items.Hook(pkit.Find, validateRecord(&executed, "module"))
	all.Hook(pkit.Find, validateRecord(&executed, "name"))
	all.Role(inv.staff).Hook(pkit.Find, validateRecord(&executed, "staff"))
	all.Role(inv.admin).Hook(pkit.Find, validateRecord(&executed, "admin"))
	updateOnly.Hook(pkit.Find, validateRecord(&executed, "update-only"))
	reports.Hook(pkit.Find, validateRecord(&executed, "reports"))
	reports.Role(inv.staff).Hook(pkit.Find, validateRecord(&executed, "reports:staff"))
	items.Hook(pkit.Update, func(_ context.Context, req pkit.HookRequest) error {
		executed = append(executed, "module")

		if req.Data["status"] == "published" {
			return errors.New("published")
		}

		return nil
	})
	all.Role(inv.staff).Hook(pkit.Update, func(_ context.Context, req pkit.HookRequest) error {
		executed = append(executed, "staff")

		if req.Scope["owner"] != req.Scope["user"] {
			return errors.New("not owner")
		}

		return nil
	})

	_, err := validateRun(inv.kit, pkit.Find, "staff", nil, nil, staffReports)
	expectOK(t, err)

	if !slices.Equal(executed, []string{"module", "name", "staff"}) {
		t.Fatalf("staff via grant: %v", executed)
	}

	executed = nil
	_, err = validateRun(inv.kit, pkit.Find, "admin", nil, nil, adminItemsAll)
	expectOK(t, err)

	if !slices.Equal(executed, []string{"module", "name", "admin"}) {
		t.Fatalf("admin direct: %v", executed)
	}

	executed = nil
	_, err = validateRun(inv.kit, pkit.Update, "admin", map[string]any{"status": "published", "owner": 2}, map[string]any{"user": 1}, adminItemsAll)

	if failures := validateHookErrors(t, err); len(failures) != 1 || failures[0].Message != "published" || failures[0].Err == nil {
		t.Fatalf("admin update: %v", err)
	}

	if !slices.Equal(executed, []string{"module"}) {
		t.Fatalf("admin update hooks: %v", executed)
	}

	executed = nil
	_, err = validateRun(inv.kit, pkit.Update, "staff", map[string]any{"id": 1, "name": "x"}, map[string]any{"user": 1, "owner": 2}, staffItemsAll)

	if failures := validateHookErrors(t, err); len(failures) != 1 || failures[0].Message != "not owner" {
		t.Fatalf("staff update: %v", err)
	}

	if !slices.Equal(executed, []string{"module", "staff"}) {
		t.Fatalf("staff update hooks: %v", executed)
	}
}

func TestValidateHooksReceiveUnresolvedPermissions(t *testing.T) {
	inv := setupInventory(t)
	var captured [][]string

	validateItems(inv.kit).Name("all").Role(inv.staff).Hook(pkit.Find, func(_ context.Context, req pkit.HookRequest) error {
		captured = append(captured, slices.Collect(req.Permissions.All()))

		return nil
	})

	_, err := validateRun(inv.kit, pkit.Find, "staff", nil, nil, staffReports)
	expectOK(t, err)

	_, err = validateRun(inv.kit, pkit.Find, "staff", nil, nil, staffItemsAll, staffReports)
	expectOK(t, err)

	if len(captured) != 2 || !slices.Equal(captured[0], []string{staffReports}) || !slices.Equal(captured[1], []string{staffItemsAll, staffReports}) {
		t.Fatalf("permissions: %v", captured)
	}
}

func TestValidateKeepsEveryHookFailureInRegistrationOrder(t *testing.T) {
	inv := setupInventory(t)
	items := validateItems(inv.kit)
	first := errors.New("first failure")

	items.Hook(pkit.Find, func(context.Context, pkit.HookRequest) error { return first })
	items.Name("all").Hook(pkit.Find, func(context.Context, pkit.HookRequest) error { return errors.New("second failure") })
	items.Name("all").Role(inv.staff).Hook(pkit.Find, func(context.Context, pkit.HookRequest) error { return errors.New("later failure") })

	data, err := validateRun(inv.kit, pkit.Find, "staff", nil, nil, staffReports)

	if data != nil {
		t.Fatalf("data on failure: %v", data)
	}

	failures := validateHookErrors(t, err)
	messages := []string{}

	for _, failure := range failures {
		messages = append(messages, failure.Message)
	}

	if !slices.Equal(messages, []string{"first failure", "second failure", "later failure"}) {
		t.Fatalf("messages: %v", messages)
	}

	if !errors.Is(failures[0], first) {
		t.Fatal("the first failure does not wrap its cause")
	}
}

func TestValidateSkipsHooksWhenDataIsDenied(t *testing.T) {
	inv := setupInventory(t)
	var executed []string

	validateItems(inv.kit).Hook(pkit.Update, validateRecord(&executed, "update"))

	_, err := validateRun(inv.kit, pkit.Update, "staff", map[string]any{"owner": 1}, nil, staffItemsAll)
	expectCode(t, err, pkit.ErrPropertiesNotAllowed)

	if len(executed) != 0 {
		t.Fatalf("hooks ran: %v", executed)
	}
}

func TestValidateSubstitutesEmptyDataAndScope(t *testing.T) {
	inv := setupInventory(t)
	var seen pkit.HookRequest

	validateItems(inv.kit).Hook(pkit.Find, func(_ context.Context, req pkit.HookRequest) error {
		seen = req

		return nil
	})

	_, err := validateRun(inv.kit, pkit.Find, "staff", nil, nil, staffReports)
	expectOK(t, err)

	if seen.Data == nil || len(seen.Data) != 0 || seen.Scope == nil || len(seen.Scope) != 0 || !slices.Equal(slices.Collect(seen.Permissions.All()), []string{staffReports}) {
		t.Fatalf("hook request: %+v", seen)
	}
}

func TestValidateContinuesAfterHookFailure(t *testing.T) {
	inv := setupInventory(t)
	items := validateItems(inv.kit)
	var executed []string

	items.Hook(pkit.Find, func(context.Context, pkit.HookRequest) error { return errors.New("synchronous failure") })
	items.Hook(pkit.Find, validateRecord(&executed, "next"))

	_, err := validateRun(inv.kit, pkit.Find, "staff", nil, nil, staffReports)

	if failures := validateHookErrors(t, err); len(failures) != 1 || failures[0].Message != "synchronous failure" {
		t.Fatalf("failures: %v", err)
	}

	if !slices.Equal(executed, []string{"next"}) {
		t.Fatalf("hooks: %v", executed)
	}
}

func TestValidateDataSubsetOnEveryMethod(t *testing.T) {
	inv := setupInventory(t)

	_, err := validateRun(inv.kit, pkit.Find, "staff", map[string]any{"id": 1}, nil, staffItemsAll)
	expectOK(t, err)

	_, err = validateRun(inv.kit, pkit.Update, "staff", map[string]any{"id": 1, "name": "x"}, nil, staffItemsAll)
	expectOK(t, err)

	_, err = validateRun(inv.kit, pkit.Create, "admin", map[string]any{"name": "x", "link": "y"}, nil, adminItemsAll)
	expectOK(t, err)

	_, err = validateRun(inv.kit, pkit.Remove, "admin", map[string]any{"id": 1}, nil, adminItemsAll)
	expectOK(t, err)
}

func TestValidateListsDeniedFields(t *testing.T) {
	inv := setupInventory(t)

	data, err := validateRun(inv.kit, pkit.Update, "staff", map[string]any{"id": 1, "name": "x", "owner": 2, "status": "draft"}, nil, staffItemsAll)

	if data != nil {
		t.Fatalf("data on failure: %v", data)
	}

	expectFields(t, err, "owner", "status")

	var failure *pkit.Error
	errors.As(err, &failure)

	if failure.Message != "fields not allowed: owner, status" {
		t.Fatalf("message: %q", failure.Message)
	}

	_, err = validateRun(inv.kit, pkit.Find, "staff", map[string]any{"owner": 2}, nil, staffItemsAll)
	expectFields(t, err, "owner")
}

func TestValidateReportsDottedKeysAndNilValues(t *testing.T) {
	inv := setupInventory(t)

	_, err := validateRun(inv.kit, pkit.Update, "staff", map[string]any{"a.b": 1}, nil, staffItemsAll)
	expectFields(t, err, "a.b")

	_, err = validateRun(inv.kit, pkit.Update, "staff", map[string]any{"id": 1, "owner": nil}, nil, staffItemsAll)
	expectFields(t, err, "owner")
}

func TestValidateEmptyDataAndWildcard(t *testing.T) {
	inv := setupInventory(t)

	_, err := validateRun(inv.kit, pkit.Find, "staff", nil, nil, staffItemsAll)
	expectOK(t, err)

	_, err = validateRun(inv.kit, pkit.Update, "staff", map[string]any{}, nil, staffItemsAll)
	expectOK(t, err)

	_, err = validateRun(inv.kit, pkit.Update, "admin", map[string]any{"owner": 9, "anything": true}, nil, adminItemsAll)
	expectOK(t, err)
}

func TestValidateReturnsTheSameDataWhenNothingIsCropped(t *testing.T) {
	inv := setupInventory(t)
	data := map[string]any{"id": 1, "name": "x"}

	got, err := validateRun(inv.kit, pkit.Update, "staff", data, nil, staffItemsAll)
	expectOK(t, err)

	if !validateSame(got, data) {
		t.Fatal("data was copied")
	}
}

func TestValidateDefaultsDataToEmpty(t *testing.T) {
	inv := setupInventory(t)

	for _, c := range []struct {
		method pkit.Method
		role   string
		id     string
	}{{pkit.Update, "admin", adminItemsAll}, {pkit.Find, "staff", staffItemsAll}} {
		got, err := validateRun(inv.kit, c.method, c.role, nil, nil, c.id)
		expectOK(t, err)

		if got == nil || len(got) != 0 {
			t.Fatalf("%s: data %v", c.method, got)
		}
	}
}

func validateCropperInventory(t *testing.T) *inventory {
	t.Helper()

	inv := &inventory{kit: pkit.New(pkit.Config{Cropper: true})}
	inv.admin, inv.staff = inv.kit.Role("admin"), inv.kit.Role("staff")

	all := validateItems(inv.kit).Name("all")
	all.Role(inv.staff).RegisterActions(pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.Fields("id", "name", "assetId")},
		pkit.Update: {Enabled: true, Fields: pkit.Fields("id", "name", "description")},
	})
	all.Role(inv.admin).RegisterActions(pkit.Actions{pkit.Update: {Enabled: true, Fields: pkit.AllFields}})
	expectOK(t, inv.kit.Check())

	return inv
}

func TestValidateCropperCrops(t *testing.T) {
	inv := validateCropperInventory(t)
	data := map[string]any{"id": 1, "name": "x", "owner": 2, "missing": nil}

	got, err := validateRun(inv.kit, pkit.Update, "staff", data, nil, staffItemsAll)
	expectOK(t, err)

	if !reflect.DeepEqual(got, map[string]any{"id": 1, "name": "x"}) || validateSame(got, data) {
		t.Fatalf("crop: %v", got)
	}

	got, err = validateRun(inv.kit, pkit.Find, "staff", map[string]any{"owner": 2}, nil, staffItemsAll)
	expectOK(t, err)

	if len(got) != 0 {
		t.Fatalf("crop to nothing: %v", got)
	}
}

func TestValidateCropperLeavesWildcardDataUntouched(t *testing.T) {
	inv := validateCropperInventory(t)
	data := map[string]any{"name": map[string]any{"first": "x", "tags": []any{"a"}}, "owner": 2}

	got, err := validateRun(inv.kit, pkit.Update, "admin", data, nil, adminItemsAll)
	expectOK(t, err)

	if !validateSame(got, data) {
		t.Fatal("wildcard data was copied")
	}
}

func TestValidateCropperPassesCroppedDataToHooks(t *testing.T) {
	inv := validateCropperInventory(t)
	var captured []map[string]any

	validateItems(inv.kit).Hook(pkit.Update, func(_ context.Context, req pkit.HookRequest) error {
		captured = append(captured, req.Data)

		return nil
	})

	_, err := validateRun(inv.kit, pkit.Update, "staff", map[string]any{"id": 1, "owner": 2}, nil, staffItemsAll)
	expectOK(t, err)

	if len(captured) != 1 || !reflect.DeepEqual(captured[0], map[string]any{"id": 1}) {
		t.Fatalf("hook data: %v", captured)
	}
}

func validateReserved(t *testing.T, cropper bool, reserved []string, paths ...string) func(map[string]any) (map[string]any, error) {
	t.Helper()

	kit := pkit.New(pkit.Config{Cropper: cropper, ReservedFields: pkit.Fields(reserved...)})
	staff := kit.Role("staff")
	kit.Module("catalog").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Update: {Enabled: true, Fields: pkit.Fields(paths...)}})
	expectOK(t, kit.Check())

	return func(data map[string]any) (map[string]any, error) {
		return kit.Validate(context.Background(), pkit.Request{Action: "catalog", Method: pkit.Update, Role: "staff", Permissions: pkit.Permissions("staff::catalog::all"), Data: data})
	}
}

func TestValidateReservedFieldsAreAllowed(t *testing.T) {
	validate := validateReserved(t, false, []string{"id", "meta.version"}, "name")
	allowed := map[string]any{"id": 1, "name": "x", "meta": map[string]any{"version": 2}}

	got, err := validate(allowed)
	expectOK(t, err)

	if !validateSame(got, allowed) {
		t.Fatal("data was copied")
	}

	_, err = validate(map[string]any{"id": 1, "meta": map[string]any{"version": 2, "owner": 3}, "user": map[string]any{"id": 4}})
	expectFields(t, err, "meta.owner", "user.id")
}

func TestValidateReservedFieldsSurviveTheCrop(t *testing.T) {
	validate := validateReserved(t, true, []string{"id", "items.id"}, "name")

	got, err := validate(map[string]any{"id": 1, "name": "x", "owner": 2, "items": []any{map[string]any{"id": 3, "secret": 4}}})
	expectOK(t, err)

	want := map[string]any{"id": 1, "name": "x", "items": []any{map[string]any{"id": 3}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("crop: %v", got)
	}
}

func TestValidateReservedFieldsRejectInvalidPaths(t *testing.T) {
	for _, path := range []string{"*", "*.id", "items[0].id", "meta..id", ""} {
		expectCode(t, pkit.New(pkit.Config{ReservedFields: pkit.Fields(path)}).Check(), pkit.ErrInvalidDefinition)
	}
}

func TestValidateRejectsInvalidDeclaredPaths(t *testing.T) {
	for _, path := range []string{"treasures[0]", "unicorn..name", "unicorn.", "*.name", "*.*"} {
		kit := pkit.New(pkit.Config{})
		kit.Module("inventory").Name("fresh").Role(kit.Role("staff")).RegisterActions(pkit.Actions{pkit.Update: {Enabled: true, Fields: pkit.Fields(path)}})
		expectCode(t, kit.Check(), pkit.ErrInvalidDefinition)
	}
}

func TestValidateNestedCropOnCleanKit(t *testing.T) {
	validate := nested(t, false, "unicorn.*")

	_, err := validate(map[string]any{"secret": map[string]any{"name": "x"}})
	expectFields(t, err, "secret.name")
}

func TestAuditRejectsInvalidMethodWithoutHooks(t *testing.T) {
	for _, method := range []pkit.Method{"", "delete", "__proto__", "Find"} {
		inv := setupInventory(t)
		runs := 0
		count := func(context.Context, pkit.HookRequest) error {
			runs++

			return nil
		}

		validateItems(inv.kit).Name("all").Hook(pkit.Update, count)
		validateItems(inv.kit).Name("all").Hook(pkit.Find, count)

		data, err := validateRun(inv.kit, method, "staff", map[string]any{"id": 1}, nil, staffItemsAll)

		if data != nil {
			t.Fatalf("%q: data %v", method, data)
		}

		expectCode(t, err, pkit.ErrInvalidInput)

		if runs != 0 {
			t.Fatalf("%q: hooks ran %d times", method, runs)
		}
	}
}

func TestAuditRunsHooksForValidMethod(t *testing.T) {
	inv := setupInventory(t)
	runs := 0

	validateItems(inv.kit).Name("all").Hook(pkit.Update, func(context.Context, pkit.HookRequest) error {
		runs++

		return nil
	})

	_, err := validateRun(inv.kit, pkit.Update, "staff", map[string]any{"id": 1}, nil, staffItemsAll)
	expectOK(t, err)

	if runs != 1 {
		t.Fatalf("hooks ran %d times", runs)
	}
}

func TestAuditRejectsInvalidRoleNames(t *testing.T) {
	for _, name := range []string{"*", "m:n", "a::b", " x", ""} {
		kit := pkit.New(pkit.Config{})
		role := kit.Role(name)
		kit.Module("inventory").Name("all").Role(role)

		expectCode(t, kit.Check(), pkit.ErrInvalidDefinition)
	}
}

func TestAuditReportsEveryHookFailure(t *testing.T) {
	inv := setupInventory(t)
	all := validateItems(inv.kit).Name("all")

	all.Hook(pkit.Find, func(context.Context, pkit.HookRequest) error { return errors.New("") })
	all.Hook(pkit.Find, func(context.Context, pkit.HookRequest) error { return errors.New("legit") })

	_, err := validateRun(inv.kit, pkit.Find, "staff", nil, nil, staffItemsAll)

	if failures := validateHookErrors(t, err); len(failures) != 2 || failures[1].Message != "legit" {
		t.Fatalf("failures: %v", err)
	}
}

func TestAuditRefusesModuleWithHooksButNoNames(t *testing.T) {
	inv := setupInventory(t)

	inv.kit.Module("archive").Hook(pkit.Remove, func(context.Context, pkit.HookRequest) error { return nil })

	_, err := inv.kit.Named()
	expectCode(t, err, pkit.ErrInvalidDefinition)

	var failure *pkit.Error
	if !errors.As(err, &failure) || failure.Message != `"archive" has hooks but no registered name` {
		t.Fatalf("message: %v", err)
	}

	data, err := validateRun(inv.kit, pkit.Find, "staff", nil, nil, staffItemsAll)

	if data != nil {
		t.Fatalf("data: %v", data)
	}

	expectCode(t, err, pkit.ErrValidation)
	expectCode(t, err, pkit.ErrInvalidDefinition)

	errors.As(err, &failure)

	if failure.Message != "registry has invalid definitions" {
		t.Fatalf("message: %q", failure.Message)
	}
}

func TestAuditRejectsInvalidProperties(t *testing.T) {
	for _, fields := range []pkit.FieldSet{pkit.Fields("*"), pkit.Fields(""), pkit.Fields("id", "id")} {
		inv := setupInventory(t)
		inv.kit.Module("inventory").Name("fresh").Role(inv.public).RegisterActions(pkit.Actions{pkit.Update: {Enabled: true, Fields: fields}})

		expectCode(t, inv.kit.Check(), pkit.ErrInvalidDefinition)
	}
}

func TestAuditUnitesFieldsOfEveryGrant(t *testing.T) {
	kit := pkit.New(pkit.Config{})
	staff := kit.Role("staff")

	kit.Module("s1").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("x")}})
	kit.Module("s2").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("x")}})
	target := kit.Module("t").Name("all")
	target.Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("a", "b", "c")}})
	target.GrantTo("staff::s1::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("b", "a")})
	target.GrantTo("staff::s2::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("c", "a")})

	validate := func(data map[string]any) error {
		_, err := kit.Validate(context.Background(), pkit.Request{Action: "t", Method: pkit.Find, Role: "staff", Permissions: pkit.Permissions("staff::s1::all", "staff::s2::all"), Data: data})

		return err
	}

	expectOK(t, validate(map[string]any{"a": 1, "b": 2, "c": 3}))
	expectFields(t, validate(map[string]any{"a": 1, "d": 4}), "d")
}
