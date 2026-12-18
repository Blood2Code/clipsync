# Build context is the repository root:  docker build -f server/Dockerfile .
FROM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/tsconfig.json ./
COPY web/src ./src
COPY web/public ./public
RUN npx tsc -p .

FROM maven:3-eclipse-temurin-21 AS build
WORKDIR /build
COPY server/pom.xml server/pom.xml
RUN mvn -q -f server/pom.xml dependency:go-offline
COPY server/src server/src
COPY --from=web /web/public web/public
RUN mvn -q -f server/pom.xml -DskipTests package

FROM eclipse-temurin:21-jre
RUN useradd --system --uid 10001 clipsync && mkdir -p /data/blobs && chown clipsync /data/blobs
ENV BLOB_DIR=/data/blobs
USER clipsync
WORKDIR /app
COPY --from=build /build/server/target/clipsync-server-*.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
