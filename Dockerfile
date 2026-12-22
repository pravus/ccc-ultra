FROM golang:1.27-alpine AS builder-ccc-ultra

WORKDIR /usr/src/ultra

COPY go.mod go.sum ./
RUN go mod download

RUN apk --no-cache add build-base git tzdata

RUN go install github.com/kevinburke/go-bindata/v4/...@v4.0.3

COPY www ./www
COPY cmd ./cmd
COPY internal ./internal

RUN go-bindata -o cmd/ultra/croesus.go -prefix www www/...

RUN CGO_ENABLED=1 go test -race ./... \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /ultra ./cmd/ultra


FROM scratch

COPY --from=builder-ccc-ultra /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder-ccc-ultra /usr/share/zoneinfo /usr/share/zoneinfo

# USER 65534:65534

COPY --from=builder-ccc-ultra /ultra /ultra

ENTRYPOINT ["/ultra"]

