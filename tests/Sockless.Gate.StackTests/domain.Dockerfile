# A Samba domain controller, which behaves like Active Directory. Started by domain.sh.
FROM alpine:3.25
RUN apk add --no-cache samba-dc samba-common-tools && rm -f /etc/samba/smb.conf
COPY domain.sh /domain.sh
ENTRYPOINT ["sh", "/domain.sh"]
