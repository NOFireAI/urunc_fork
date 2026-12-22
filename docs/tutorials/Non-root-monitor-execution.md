# Non-root execution of the monitor { #non-root-execution-of-monitor }

To enhance security, `urunc` supports running the monitor process (virtual
machine monitor or seccomp monitor) as a non-root user. This can be as simple as
setting the respective uid/gid for the execution of the container.

## Running the monitor as non-root user

By default `urunc` will execute the monitor setting up the `uid`, `gid` and
`additionalGids` from the [container's OCI
configuration](https://github.com/opencontainers/runtime-spec/blob/main/config.md#posix-platform-user).
As a result, we simply need to instruct `urunc` to run a container as the desired
user.

### Rootless containerd

Under a rootless containerd, the user of a non-root container is a subordinate id
of the user who started containerd. That id cannot open `/dev/kvm`, or connect to
the socket of a network gateway that belongs to that user. `urunc` detects this
case from its user namespace and runs the monitor as the namespace's root, which
is the unprivileged user who started containerd, with every capability dropped
and `no_new_privs` set. The process in the guest still runs as the container's
user.

The monitor keeps none of the supplementary groups of the unprivileged user, so
membership in the `kvm` group does not give it `/dev/kvm`. The user itself needs
access to the device, for example with `setfacl -m u:<user>:rw /dev/kvm`. The same
holds for a container that runs as root when its `additionalGids` is not empty.
With an empty list its monitor keeps the groups of the unprivileged user.

`urunc` does this only when the namespace maps id 0 alone onto an id other than 0
of the namespace above, for both uids and gids, as rootlesskit does. With a 9pfs
rootfs the monitor itself serves the container's files, so it keeps the
container's user.

### Docker and nerdctl

In the case of Docker and nerdctl, we can set the user and the groups of the
container with the `--user <uid>:<gid>` option and the additional groups using
`--group-add <gid>` option for each additional group. Therefore, to run a KVM-enabled
monitor with `urunc` as `nobody`, we use the following command:

/// tab | Docker

```bash
sudo docker run --user 65534:65534 --runtime "io.containerd.urunc.v2" --rm -it harbor.nbfc.io/nubificus/urunc/nginx-firecracker-unikraft-initrd:latest
```

///

/// tab | nerdctl

```bash
sudo nerdctl run --user 65534:65534 --runtime "io.containerd.urunc.v2" --rm -it harbor.nbfc.io/nubificus/urunc/nginx-firecracker-unikraft-initrd:latest
```

///

### In a Kubernetes deployment { #in-a-k8s-deployment }

Similarly, in the case of Kubernetes, we can specify the user
and the groups of the monitor process by defining the container's user and groups. We can do that in
the `securityContext` field of the deployment YAML:

```yaml
securityContext:
  runAsUser: 65534
  runAsGroup: 65534
  supplementalGroups: [1000]
```

For more information regarding the Security Context of a Pod / Container take a
look at [Kubernetes's
documentation](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/).
