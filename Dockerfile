FROM golang:1.21-alpine AS builder
WORKDIR /app

# Copy source first so go mod tidy can resolve which packages are actually used.
COPY . .
RUN go mod tidy && \
    CGO_ENABLED=0 GOOS=linux go build -o staysync ./cmd/gateway

FROM alpine:3.19
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /app/staysync .
CMD ["./staysync"]
