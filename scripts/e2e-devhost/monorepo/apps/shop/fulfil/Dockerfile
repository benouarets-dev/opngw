# shop/fulfil, built by BuildKit from the repository (context apps/shop: the module and the SDK).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/fulfil ./fulfil

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/fulfil /fulfil
EXPOSE 8080
ENTRYPOINT ["/fulfil"]
