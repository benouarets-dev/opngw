# opngw's PostgreSQL image (ADR-0126 §1): the official postgres:<major>-alpine image plus pgvector
# and PostGIS, so instances move to it from the official image through a minor upgrade
# (ADR-0106: same musl C library, locale behaviour and data format).
#
#   docker build --build-arg PG_MAJOR=18 -t opngw-postgres:18 deploy/postgres
#
# Both extensions are built from pinned, checksummed source tarballs; the build tools are removed
# again and only the runtime libraries the new files need stay. PostGIS is built without raster
# (no GDAL, no out-of-database raster files), SFCGAL, topology and the address standardizer:
# opngw's allow-list offers `postgis` only. pgvector is built without -march=native (OPTFLAGS),
# so the image runs on every CPU of its architecture.
ARG PG_MAJOR=18
FROM docker.io/library/postgres:${PG_MAJOR}-alpine

ARG PGVECTOR_VERSION=0.8.7
ARG PGVECTOR_SHA256=cac0b10c360f05b2d521200105ba3697e773d4cd3731f5a915a7e37ebe0bea85
ARG POSTGIS_VERSION=3.6.4
ARG POSTGIS_SHA256=ed8dc6679f1e06f7b113592b04cde2a7e00f1b1e681294c8ca2204058990cec6

LABEL org.opencontainers.image.title="opngw PostgreSQL" \
      org.opencontainers.image.description="PostgreSQL with pgvector and PostGIS for opngw (ADR-0126)"

RUN set -eux; \
    apk add --no-cache --virtual .opngw-build-deps \
        build-base perl bison flex file pax-utils \
        geos-dev proj-dev json-c-dev libxml2-dev protobuf-c-dev; \
    mkdir -p /usr/src/pgvector /usr/src/postgis; \
    wget -q -O /tmp/pgvector.tar.gz \
        "https://github.com/pgvector/pgvector/archive/refs/tags/v${PGVECTOR_VERSION}.tar.gz"; \
    echo "${PGVECTOR_SHA256}  /tmp/pgvector.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/pgvector.tar.gz -C /usr/src/pgvector --strip-components=1; \
    make -C /usr/src/pgvector -j"$(nproc)" with_llvm=no OPTFLAGS=""; \
    make -C /usr/src/pgvector install with_llvm=no OPTFLAGS=""; \
    wget -q -O /tmp/postgis.tar.gz \
        "https://download.osgeo.org/postgis/source/postgis-${POSTGIS_VERSION}.tar.gz"; \
    echo "${POSTGIS_SHA256}  /tmp/postgis.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/postgis.tar.gz -C /usr/src/postgis --strip-components=1; \
    cd /usr/src/postgis; \
    ./configure --without-raster --without-sfcgal --without-topology \
        --without-address-standardizer --without-phony-revision --without-gui \
        --with-protobuf; \
    # Serial: PostGIS's extension upgrade scripts race with each other under -j (they read
    # rtpostgis.sql.tmp before it is written, seen on 4-core release runners).
    make with_llvm=no; \
    make install with_llvm=no; \
    cd /; \
    runDeps="$(scanelf --needed --nobanner --format '%n#p' --recursive /usr/local \
        | tr ',' '\n' | sort -u \
        | awk 'system("[ -e /usr/local/lib/" $1 " ]") == 0 { next } { print "so:" $1 }')"; \
    apk add --no-cache --virtual .opngw-run-deps $runDeps; \
    apk del --no-network .opngw-build-deps; \
    rm -rf /usr/src/pgvector /usr/src/postgis /tmp/pgvector.tar.gz /tmp/postgis.tar.gz; \
    rm -f /usr/local/bin/shp2pgsql /usr/local/bin/pgsql2shp /usr/local/bin/raster2pgsql; \
    for extension in vector postgis pg_trgm; do \
        test -f "/usr/local/share/postgresql/extension/${extension}.control"; \
    done
