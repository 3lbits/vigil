package ui

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/a-h/templ"
)

// Regenerate with go test ./internal/ui -update and review the raw HTML diff.
var update = flag.Bool("update", false, "update UI golden files")

func TestGolden(t *testing.T) {
	attrs := templ.Attributes{"data-control": "example"}
	option := templ.Raw(`<option value="risk">Risk</option>`)
	tests := []struct {
		name      string
		component templ.Component
		child     templ.Component
	}{
		{"Button", Button(ButtonProps{}), nil},
		{"Button_full", Button(ButtonProps{Variant: "secondary", Size: "sm", Attrs: templ.Attributes{"type": "submit", "disabled": true}}), templ.Raw("Save")},
		{"Button_primary", Button(ButtonProps{Variant: "primary", Size: "md"}), templ.Raw("Save")},
		{"Button_secondary", Button(ButtonProps{Variant: "secondary", Size: "md"}), templ.Raw("Save")},
		{"Button_ghost", Button(ButtonProps{Variant: "ghost", Size: "md"}), templ.Raw("Save")},
		{"Badge", Badge(BadgeProps{}), nil},
		{"Badge_full", Badge(BadgeProps{Variant: "success", Class: "ml-2", Attrs: attrs}), templ.Raw("Ready")},
		{"Badge_default", Badge(BadgeProps{Variant: "default"}), templ.Raw("Status")},
		{"Badge_success", Badge(BadgeProps{Variant: "success"}), templ.Raw("Status")},
		{"Badge_warning", Badge(BadgeProps{Variant: "warning"}), templ.Raw("Status")},
		{"Badge_danger", Badge(BadgeProps{Variant: "danger"}), templ.Raw("Status")},
		{"Badge_neutral", Badge(BadgeProps{Variant: "neutral"}), templ.Raw("Status")},
		{"Badge_implemented", Badge(BadgeProps{Variant: "implemented"}), templ.Raw("Status")},
		{"Badge_in_progress", Badge(BadgeProps{Variant: "in_progress"}), templ.Raw("Status")},
		{"Badge_planned", Badge(BadgeProps{Variant: "planned"}), templ.Raw("Status")},
		{"Badge_deprecated", Badge(BadgeProps{Variant: "deprecated"}), templ.Raw("Status")},
		{"StatusBadge", StatusBadge(""), nil},
		{"StatusBadge_implemented", StatusBadge("implemented"), nil},
		{"StatusBadge_in_progress", StatusBadge("in_progress"), nil},
		{"StatusBadge_planned", StatusBadge("planned"), nil},
		{"StatusBadge_deprecated", StatusBadge("deprecated"), nil},
		{"StatusBadge_unknown", StatusBadge("A & B"), nil},
		{"Card", Card(CardProps{}), nil},
		{"Card_full", Card(CardProps{Class: "mt-2", Padding: "p-6", Accent: "border-t-red-500", Attrs: attrs}), templ.Raw("Details")},
		{"EmptyState", EmptyState(EmptyStateProps{}), nil},
		{"EmptyState_full", EmptyState(EmptyStateProps{TestID: "empty", Class: "mt-2", Attrs: attrs}), templ.Raw("No results")},
		{"Field", Field("", "", false), nil},
		{"Field_full", Field("type", "label_type", true), Input(InputProps{ID: "type", Name: "type", Required: true})},
		{"Input", Input(InputProps{}), nil},
		{"Input_full", Input(InputProps{ID: "email", Name: "email", Type: "email", Placeholder: "Email", Value: "a@example.org", Required: true, Class: "mt-2", Attrs: attrs}), nil},
		{"Textarea", Textarea(TextareaProps{}), nil},
		{"Textarea_full", Textarea(TextareaProps{ID: "notes", Name: "notes", Placeholder: "Notes", Value: "A & B", Required: true, Class: "mt-2", Attrs: attrs}), nil},
		{"Select", Select(SelectProps{}), nil},
		{"Select_full", Select(SelectProps{ID: "type", Name: "type", Required: true, Class: "mt-2", Attrs: attrs}), option},
		// Preserve the duplicate class attributes from Attrs so the eventual fix is visible in the diff.
		{"Table", Table(TableProps{}), nil},
		{"Table_full", Table(TableProps{Attrs: templ.Attributes{"class": "text-xs", "id": "risk"}}), templ.Raw("<tbody><tr><td>Risk</td></tr></tbody>")},
		{"THead", THead(THeadProps{}), nil},
		{"THead_full", THead(THeadProps{Attrs: templ.Attributes{"class": "bg-sand-100", "id": "risk"}}), templ.Raw("<tr><th>Name</th></tr>")},
		{"Tr", Tr(TrProps{}), nil},
		{"Tr_full", Tr(TrProps{Attrs: templ.Attributes{"class": "border-b", "id": "risk"}}), templ.Raw("<td>Risk</td>")},
		{"Th", Th(ThProps{}), nil},
		{"Th_full", Th(ThProps{Attrs: templ.Attributes{"class": "px-4", "id": "risk"}}), templ.Raw("Name")},
		{"Td", Td(TdProps{}), nil},
		{"Td_full", Td(TdProps{Attrs: templ.Attributes{"class": "py-1", "id": "risk"}}), templ.Raw("Risk")},
		{"SortTh_unsorted", SortTh("Name", "name", SortState{}, "/risks", "#results", "filters", "px-4"), nil},
		{"SortTh_asc", SortTh("Name", "name", SortState{Col: "name", Dir: "asc"}, "/risks", "#results", "filters", "px-4"), nil},
		{"SortTh_desc", SortTh("Name", "name", SortState{Col: "name", Dir: "desc"}, "/risks", "#results", "filters", "px-4"), nil},
		{"FilterBar", FilterBar(FilterBarProps{}), nil},
		{"FilterBar_full", FilterBar(FilterBarProps{ID: "filters", Action: "/risks", Target: "#results", Class: "mt-2"}), FilterSubmit("label_filter")},
		{"FilterSearch", FilterSearch(FilterSearchProps{}), nil},
		{"FilterSearch_full", FilterSearch(FilterSearchProps{ID: "search", Name: "query", Value: "A & B", Placeholder: "Search", Columns: []string{"label_name"}, FormID: "filters", Action: "/risks", Target: "#results", Class: "mt-2"}), nil},
		{"FilterMine", FilterMine(false, ""), nil},
		{"FilterMine_full", FilterMine(true, "label_mine_only"), nil},
		{"FilterSelect", FilterSelect("", ""), nil},
		{"FilterSelect_full", FilterSelect("type", "Type"), option},
		{"FilterSubmit", FilterSubmit(""), nil},
		{"FilterSubmit_full", FilterSubmit("label_filter"), nil},
		{"ProgressBar", ProgressBar(0, ""), nil},
		{"ProgressBar_full", ProgressBar(45, "bg-blue-500"), nil},
		{"ProgressBarThin", ProgressBarThin(0, ""), nil},
		{"ProgressBarThin_full", ProgressBarThin(45, "bg-blue-500"), nil},
		{"CoverageProgressBar", CoverageProgressBar(0), nil},
		{"CoverageProgressBar_full", CoverageProgressBar(70), nil},
		{"MetricCard", MetricCard("", "", "", "", ""), nil},
		{"MetricCard_full", MetricCard("Risks", "3", "Open", "text-red-600", "text-red-700"), nil},
		{"Flash", Flash("", ""), nil},
		{"Flash_full", Flash("Saved", "success"), nil},
		{"IconSVG", IconSVG("", 0), nil},
		{"IconSVG_full", IconSVG("search", 16), nil},
	}
	if *update {
		if err := os.MkdirAll("testdata", 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var children []templ.Component
			if tt.child != nil {
				children = append(children, tt.child)
			}
			got := renderHTML(t, tt.component, children...)
			base := filepath.Join("testdata", tt.name)
			path := base + ".html"
			if *update {
				if err := os.WriteFile(path, []byte(got), 0644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil || got != string(want) {
				actual := base + ".actual.html"
				if writeErr := os.WriteFile(actual, []byte(got), 0644); writeErr != nil {
					t.Fatal(writeErr)
				}
				if err != nil {
					t.Fatalf("%v (rendered output in %s)", err, actual)
				}
				t.Fatalf("rendered HTML differs: compare %s with %s", path, actual)
			}
		})
	}
}
