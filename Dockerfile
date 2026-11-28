# Etapa 1: compila la libreria de FirmaEC (revision fija) y el servicio.
FROM maven:3.9-eclipse-temurin-17 AS build

ARG FIRMADIGITAL_REPO=https://minka.gob.ec/mintel/ge/firmaec/firmadigital-libreria.git
ARG FIRMADIGITAL_REV=014b32719ad9d0ead566e9b007ceffbdefcbe0e0

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /libreria
RUN git init . \
    && git remote add origin "$FIRMADIGITAL_REPO" \
    && git fetch --depth 1 origin "$FIRMADIGITAL_REV" \
    && git checkout FETCH_HEAD \
    && mvn -B -q install -DskipTests -Dmaven.compiler.source=17 -Dmaven.compiler.target=17

WORKDIR /app
COPY pom.xml .
COPY src ./src
RUN mvn -B -q package -DskipTests

# Etapa 2: imagen final minima, sin privilegios.
FROM eclipse-temurin:17-jre-alpine

RUN addgroup -S firma && adduser -S -G firma firma
WORKDIR /app
COPY --from=build /app/target/*.jar app.jar

ENV SERVER_ADDRESS=0.0.0.0 \
    PORT=8085
USER firma
EXPOSE 8085

HEALTHCHECK --interval=10s --timeout=5s --retries=5 \
    CMD wget -qO- "http://127.0.0.1:${PORT}/health" || exit 1

ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "app.jar"]
