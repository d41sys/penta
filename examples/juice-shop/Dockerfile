# Juice Shop 20.5.0, unmodified, behind the gateway that adds the flaws it lacks.
FROM alpine:3.23 AS samples
COPY samples/binary /src
RUN sh /src/build.sh /out

FROM bkimminich/juice-shop@sha256:c8288fd89be5f223479806211603c3de10c62fc650bba101772f2aef5abeef0d
# The shop's image has no shell, and /lab/ping needs a real one to inject into.
COPY --from=busybox:1.37-musl /bin/busybox /bin/sh
COPY --from=busybox:1.37-musl /bin/busybox /bin/sleep
COPY gateway /lab/gateway
COPY samples/text /lab/samples/text
COPY --from=samples /out /lab/samples/binary
EXPOSE 3000 3443-3446
CMD ["/lab/gateway/server.js"]
