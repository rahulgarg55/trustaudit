# Multi-stage build targeting Java 8 (Eclipse Temurin)
FROM maven:3.8.8-eclipse-temurin-8-alpine AS build
WORKDIR /app
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src ./src
RUN mvn -B -q package -DskipTests

FROM eclipse-temurin:8-jre-alpine
WORKDIR /app
RUN addgroup -S app && adduser -S app -G app \
    && mkdir -p /app/data && chown -R app:app /app
COPY --from=build /app/target/trustaudit.jar /app/trustaudit.jar
USER app
ENV PORT=8080
ENV JAVA_OPTS="-Xmx320m -Xms64m -XX:+UseG1GC"
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD wget -qO- http://localhost:${PORT}/actuator/health || exit 1
ENTRYPOINT ["sh", "-c", "java $JAVA_OPTS -Dserver.port=${PORT} -jar /app/trustaudit.jar"]
