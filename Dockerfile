FROM golang:1.25.1-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o /pineproxy ./main.go

FROM alpine:3.18
RUN addgroup -S app && adduser -S -G app app
COPY --from=builder /pineproxy /usr/local/bin/pineproxy
USER app
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/pineproxy"]
