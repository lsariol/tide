# The Go version matches go.mod's; they're bumped together.
FROM golang:1.27.5-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tide ./cmd/tide

# Built before every deploy: a failure stops the deploy. Database tests skip here, with no Postgres.
FROM builder AS test
RUN apk add --no-cache gcc musl-dev
RUN unformatted="$(gofmt -l .)" && [ -z "$unformatted" ] || { echo "These files need gofmt:"; echo "$unformatted"; exit 1; }
RUN go vet ./...
RUN CGO_ENABLED=1 go test -race -short -count=1 ./...

# Pinned on purpose; bumped with a release.
FROM alpine:3.24
RUN apk add --no-cache ca-certificates
COPY --from=builder /app/tide /tide
USER 10001:10001
EXPOSE 4040
CMD ["/tide", "serve"]
