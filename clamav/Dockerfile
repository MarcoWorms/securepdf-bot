FROM clamav/clamav:1.5.4

RUN apk upgrade --no-cache

COPY clamd-securepdf.conf /tmp/clamd-securepdf.conf
RUN cat /tmp/clamd-securepdf.conf >> /etc/clamav/clamd.conf \
    && rm /tmp/clamd-securepdf.conf
