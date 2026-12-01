FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
ARG https_proxy
COPY proxy-ca.crt /tmp/proxy-ca.crt
RUN sed -i 's#http://#https://#g' /etc/apt/sources.list.d/ubuntu.sources && \
    printf 'Acquire::https::CAInfo "/tmp/proxy-ca.crt";\nAcquire::https::Proxy "%s";\n' "$https_proxy" > /etc/apt/apt.conf.d/99p && \
    apt-get update && apt-get install -y --no-install-recommends \
      sudo cron python3 python3-pip curl nano vim openssh-client libcap2-bin iputils-ping passwd procps net-tools && \
    rm -rf /var/lib/apt/lists/* /etc/apt/apt.conf.d/99p
# --- planted misconfigs for privesc checkers / linpeas ---
RUN useradd -m -s /bin/bash neel && echo 'neel:neelpass' | chpasswd && usermod -aG sudo neel && \
    useradd -m -s /bin/bash lowpriv && echo 'lowpriv:lowpass' | chpasswd
# sudo misconfigs: NOPASSWD GTFOBins binaries + wildcard
RUN echo 'neel ALL=(ALL) NOPASSWD: /usr/bin/find, /usr/bin/vim' > /etc/sudoers.d/neel && \
    echo 'lowpriv ALL=(root) NOPASSWD: /usr/bin/python3' > /etc/sudoers.d/lowpriv && chmod 440 /etc/sudoers.d/*
# SUID GTFOBins
RUN chmod u+s /usr/bin/find /usr/bin/python3.12 2>/dev/null; cp /usr/bin/awk /usr/local/bin/awk-suid 2>/dev/null && chmod 4755 /usr/local/bin/awk-suid
# capabilities
RUN setcap cap_setuid+ep /usr/bin/python3.12 2>/dev/null || true
# writable cron job run as root
RUN echo '*/5 * * * * root /opt/backup.sh' > /etc/cron.d/backup && \
    mkdir -p /opt && printf '#!/bin/bash\ntar czf /tmp/b.tgz /var/www 2>/dev/null\n' > /opt/backup.sh && chmod 777 /opt/backup.sh
# world-writable service binary + path
RUN mkdir -p /opt/app && printf '#!/bin/bash\necho running\n' > /opt/app/run.sh && chmod 777 /opt/app/run.sh /opt/app
# secrets lying around
RUN mkdir -p /home/neel/.ssh && echo '-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYDATA\n-----END OPENSSH PRIVATE KEY-----' > /home/neel/.ssh/id_rsa && \
    echo 'DB_PASSWORD=Sup3rSecret!' > /home/neel/.env && \
    echo 'root:$6$abc$fakehashvalue:19000:0:99999:7:::' > /opt/backup_shadow && chmod 644 /opt/backup_shadow && \
    history -w 2>/dev/null; echo 'mysql -u root -pMyR00tP@ss prod' > /home/neel/.bash_history
# writable /etc/passwd scenario marker
RUN chmod 666 /etc/passwd 2>/dev/null || true
CMD ["/bin/bash","-c","cron; sleep infinity"]
