# ---- build ----
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/signflow ./cmd/signflow

# ---- runtime ----
FROM gcr.io/distroless/static-debian12
COPY --from=build /out/signflow /signflow
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/signflow"]
