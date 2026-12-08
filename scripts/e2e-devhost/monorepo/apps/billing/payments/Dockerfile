# billing/payments, built by BuildKit from the repository (context apps/billing).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/payments ./payments

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/payments /payments
EXPOSE 8080
ENTRYPOINT ["/payments"]
