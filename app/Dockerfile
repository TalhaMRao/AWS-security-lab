# Only for scanning. Don't run it.
# Old Alpine and a Log4Shell version of log4j.
# To fix: ALPINE_VERSION=3.25, LOG4J_VERSION=2.26.1
ARG ALPINE_VERSION=3.18
FROM alpine:${ALPINE_VERSION}
ARG LOG4J_VERSION=2.14.1
ADD https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/${LOG4J_VERSION}/log4j-core-${LOG4J_VERSION}.jar /app/lib/
