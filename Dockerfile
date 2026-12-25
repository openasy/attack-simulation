# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM ghcr.io/openasy/base-build:0.1.0 AS build
COPY . .
RUN --mount=type=cache,target=/root/.npm openasy-build

# Node runs the TypeScript sources directly; only production dependencies are copied. Attack Simulation hands an agent
# a test's pack id and reads the detecting products over HTTP; it needs no other tool (ADR 0072).
FROM ghcr.io/openasy/base:0.1.0
COPY --from=build /out /
# Everything that is written goes to /data, so the root filesystem can be read-only (ADR 0022).
ENV ATTACKSIM_DB=/data/attack-simulation.db
VOLUME /data
EXPOSE 8080
