#!/bin/sh
# Run inside a disposable Alpine ARM64 QEMU lab, never on the host.
set -eu
cd /lab
case "$1" in 1|2|3) n=$1;; *) exit 2;; esac
port=$((18750+n))
root=/tmp/guest$n
mkdir -p "$root"/bin "$root"/dev "$root"/proc "$root"/sys "$root"/data
cp /bin/busybox.static "$root"/bin/busybox
ln -sf busybox "$root"/bin/sh
cp entry-arm64 "$root"/entry
cp fixture-arm64 "$root"/fixture
for m in virtio_net virtio_blk ext4;do
 modprobe --show-depends -S "$(ls /lib/modules |head -1)" "$m"|awk '{print $2}'|while read -r file;do gzip -dc "$file" >"$root/$(basename "$file" .gz)";done
done
cat >"$root"/init <<'BOOT'
#!/bin/sh
set -e
/bin/busybox --install -s /bin
mount -t devtmpfs dev /dev
mount -t proc proc /proc
mount -t sysfs sys /sys
for m in failover net_failover virtio_net virtio_blk jbd2 mbcache crc16 ext4;do insmod /$m.ko;done
ip link set lo up
ip addr add 10.0.2.15/24 dev eth0
ip link set eth0 up
ip route add default via 10.0.2.2
mount -t ext4 /dev/vda /data
test -f /data/marker || cat /proc/sys/kernel/random/uuid >/data/marker
cat /proc/sys/kernel/random/boot_id >/data/boot
cat /proc/meminfo >/data/memory
cat /proc/stat >/data/cpu
sync
/fixture &
export OWNDOCK_ISOLATED_VM=1
exec /entry /config
BOOT
chmod 755 "$root"/init
echo '{"Listen":"0.0.0.0:8081","Backend":"127.0.0.1:8080","Health":"/marker"}' >"$root"/config
(cd "$root";find .|cpio -o -H newc > /tmp/guest$n.cpio)
if [ ! -f /tmp/vol$n ];then truncate -s 32M /tmp/vol$n;mkfs.ext4 -q /tmp/vol$n;fi
exec qemu-system-aarch64 -M virt -cpu cortex-a72 -smp "$n" -m "$((160+n*64))" -nodefaults -display none -serial file:/tmp/vm$n.log -no-reboot -kernel /boot/vmlinuz-virt -initrd /tmp/guest$n.cpio -append 'console=ttyAMA0 panic=1' -drive file=/tmp/vol$n,if=virtio,format=raw -netdev user,id=n,restrict=on,hostfwd=tcp::"$port"-:8081 -device virtio-net-pci,netdev=n -pidfile /tmp/vm$n.pid -daemonize
