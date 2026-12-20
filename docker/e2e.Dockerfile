# syntax=docker/dockerfile:1

# Test-only image layered on the appliance runtime for reload-failure E2E.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}

RUN mv /usr/local/sbin/nginx /usr/local/sbin/nginx.real
COPY docker/e2e-nginx-wrapper.sh /usr/local/sbin/nginx
RUN chmod 0755 /usr/local/sbin/nginx /usr/local/sbin/nginx.real
