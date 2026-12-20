# SignFlow - Week 3: Templ (typed HTML)

## Run
```
go install github.com/a-h/templ/cmd/templ@latest
go mod tidy
templ generate        # compiles internal/web/*.templ -> *_templ.go
go run ./cmd/signflow # http://localhost:8080
```
Loop: edit `.templ` -> `templ generate` -> reload. Commit the generated `*_templ.go` files.

## Week 3 files
- internal/web/layout.templ     - shared shell (`Layout(title)` + `{ children... }`)
- internal/web/components.templ - Header, Footer, StatusBadge, Feature, Button, DocumentRow
- internal/web/home.templ, about.templ, notfound.templ - pages
- internal/web/helpers.go       - plain Go helper used by a template
- internal/handlers/render.go   - `render()` helper; handlers.go calls `web.Home()` / `web.About()`

Weeks 1-2 baseline (router, health, static, main) is included only so it builds.
Put `htmx.min.js` from the course starter into `static/assets/js/`.
