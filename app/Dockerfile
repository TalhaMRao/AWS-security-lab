# Only for scanning. Don't run it.
# The values here are the fixed ones. The pipeline also builds the old
# image (Alpine 3.18, log4j 2.14.1 with Log4Shell) to compare.
ARG ALPINE_VERSION=3.25
FROM alpine:${ALPINE_VERSION}
ARG LOG4J_VERSION=2.26.1
ADD https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/${LOG4J_VERSION}/log4j-core-${LOG4J_VERSION}.jar /app/lib/
