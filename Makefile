.PHONY: generate run build test
generate: ## regenerate sqlc + templ output (commit the results)
	sqlc generate
	templ generate
run: generate
	go run ./cmd/signflow
build:
	go build -o bin/signflow ./cmd/signflow
test:
	go test ./...
