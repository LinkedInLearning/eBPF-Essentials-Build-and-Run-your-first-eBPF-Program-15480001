# eBPF Essentials: Build and Run your first eBPF Program
This is the repository for the LinkedIn Learning course `eBPF Essentials: Build and Run your first eBPF Program`. The full course is available from [LinkedIn Learning][lil-course-url].

![course-name-alt-text][lil-thumbnail-url]

## Course description
<p>eBPF* has quietly become the foundation of modern infrastructure. In this course, principal engineer Nico Vibert explains what eBPF is, why the limits of kernel modules made it necessary, and why developers, network engineers, and platform engineers are all treating it as a skill worth having. Learn how eBPF actually works programs, hooks, and events. Learn about program types and where they attach. Examine maps that share data with user space. Explore the verifier that keeps it all safe to run plus what it delivers in practice for observability, networking performance, and runtime security. Follow along to write, build, load, and run your first eBPF program, using an optional cloud-based environment so you don't need a local kernel setup. </p><p>
*Note: Originally meant "extended Berkeley Packet Filter" </p>

## Learning objectives

- Explain what eBPF is and why the limits of kernel modules and slow kernel development made it necessary.
- Explain why eBPF is described as the future of networking, and how it supports networking and security for multi-tenant clusters. 
- Describe the observability, networking, load-balancing, and runtime-security gains eBPF delivers, supported with data.
- Describe how eBPF programs attach to kernel hooks and run on events, and identify the main program types and their attachment points.
- Explain how eBPF maps share state between the kernel and user space.
- Explain how the verifier keeps eBPF programs safe to run, and describe the role of helpers and JIT compilation.
- Prepare an eBPF development environment, write a simple eBPF program, and build, run, and interpret its output.

## About these exercise files

This repository goes with the hands-on chapter of the course. In it, you write, build and run one small eBPF program, **drop_ping**. It's an XDP program that drops every ping arriving on a network interface, and counts how many it dropped.

You'll take it through every step of an eBPF program's life: compile, load, verify, attach, run, inspect and remove. At the end, you'll break it on purpose to see the verifier at work.

Following along is optional. You can simply watch the videos. But if you'd like to try it yourself, everything you need is here.

| File | What it is |
|---|---|
| `chapter-5/drop_ping.c` | The program you write in the course |
| `chapter-5/drop_ping_broken.c` | The same program with one safety check removed, for the verifier demo |
| `.devcontainer/` | The GitHub Codespace setup: a Linux environment with all the tools installed |
| `scripts/verify.sh` | Runs every step below and checks the results |
| `scripts/mount-kernel-fs.sh` | Mounts the kernel filesystems that bpftrace and bpftool need. The Codespace runs it for you |

---

## 1. Set up your environment

> Video: **Set up your eBPF development environment**

### Open the Codespace

On this repository's page, click **Code**, then **Codespaces**, then **Create codespace on main**. All you need is a free GitHub account. After a minute or two, you'll have a Linux environment in your browser, with a terminal and everything already installed:

- **clang and LLVM**: the compiler that turns C into eBPF bytecode
- **libbpf headers**: the definitions of the helpers and macros we use
- **bpftool**: to inspect programs and maps in the kernel
- **bpftrace**: for one-liners
- **iproute2**: the standard Linux networking tool, to attach our program to an interface

Loading eBPF programs requires privileges, so the Codespace runs as a **privileged container** and you'll use `sudo` for most commands. That's perfect for a lab. On a real production machine, only trusted tools should have that level of access.

### Check the kernel version

Run:

```bash
uname -r
```

You should see a recent kernel. In a Codespace, it's an Azure kernel, for example:

```
6.8.0-1064-azure
```

eBPF features arrive with newer kernels, so it's always worth knowing which one you're on.

### See the eBPF programs already running

Run:

```bash
sudo bpftool prog list
```

You should see a list of programs, each with an ID, a type such as `cgroup_skb`, `cgroup_device` or `lsm`, and the word `jited`. Each entry looks like this one:

```
2: cgroup_skb  name egress  tag 3629986f5d8e9bc6  gpl
        loaded_at 2026-11-09T00:23:22+0000  uid 0
        xlated 744B  jited 536B  memlock 4096B  map_ids 15,13,11,16,14
```

This command lists every eBPF program currently loaded in the kernel. Before we've written a single line, there are already eBPF programs running here, loaded by the system and the tools around it. Keep this list in mind: we'll find our own program in it later.

### Run a bpftrace one-liner

Run:

```bash
sudo bpftrace -e 'tracepoint:sched:sched_process_exec /comm == "sudo"/ { printf("%s started, PID %d\n", comm, pid); }'
```

You should see:

```
Attaching 1 probe...
```

This one-liner attaches to the event that fires each time a program starts on this machine. A Codespace runs lots of programs in the background, so the filter between the slashes, `/comm == "sudo"/`, keeps only one: `sudo`, the command a user runs to get root privileges. The filter runs in the kernel, so the rest are never even sent to bpftrace.

Now open a second terminal (the **+** in the terminal panel), and run:

```bash
sudo ls
```

Back in the first terminal, you should see a new line, with a different process ID each time:

```
sudo started, PID 16850
```

If you do, everything works: the kernel accepts eBPF programs, the verifier passed this one, and it's attached. Press **Ctrl+C** in the first terminal to stop it.

This tiny one-liner is a first step towards something security teams care about: spotting **privilege escalation**, when a process gains privileges it shouldn't have. Security tools built on eBPF, such as [Tetragon](https://tetragon.io/docs/use-cases/linux-process-credentials/), watch for this kind of event.

---

## 2. Write a simple eBPF program

> Video: **Write a simple eBPF program**

Open `chapter-5/drop_ping.c` in the editor. It's about 40 lines of C. Here's what each part does:

| Lines | What they do |
|---|---|
| The `#include` lines | The first four come from the Linux kernel. They describe what an Ethernet header and an IP header look like, and give names to protocol numbers like ICMP, which is what ping uses. The last two come from libbpf: the helper functions and a few handy macros. |
| `struct { … } drop_count SEC(".maps");` | The **map** where we keep our counter: an array with a single slot, number zero, holding a 64-bit number. |
| `SEC("xdp")` and `int drop_ping(struct xdp_md *ctx)` | Marks this as an **XDP program**, the type that runs at the network driver. Each time a packet arrives, the function is called with the packet as its **context**. From that context, we get two pointers: where the packet starts (`data`) and where it ends (`data_end`). |
| The Ethernet header block | Checks that the Ethernet header fits inside the packet, then looks at the protocol field. If the packet isn't IPv4, it returns `XDP_PASS` and the packet carries on as normal. |
| The IP header block | Same pattern: check the IP header fits, then read the protocol field. If it isn't ICMP, it isn't a ping, so we let it pass. |
| The counter block | It's a ping. We look up slot zero in the map with a **helper function**, check the pointer isn't empty (the verifier insists), and add one with an atomic add, because the program can run on several CPUs at the same time. |
| `return XDP_DROP;` | The verdict: the packet is discarded, right there at the driver. |
| `char LICENSE[] SEC("license") = "GPL";` | Declares the licence. The kernel checks it, because some helpers can only be used by GPL-compatible programs. Our program doesn't use any of those, so it would still load without this line. Add `bpf_printk`, a GPL-only helper, and the kernel refuses it: `cannot call GPL-restricted function from non-GPL compatible program`. |

Notice what's not here: there's no user space program. For this first program, we use standard tools to load it and read the map.

---

## 3. Build, run, and read your eBPF program

> Video: **Build, run, and read your eBPF program**

Run everything from the `chapter-5` folder:

```bash
cd chapter-5
```

### Compile the program

Run:

```bash
clang -O2 -g -target bpf -I/usr/include/$(uname -m)-linux-gnu -c drop_ping.c -o drop_ping.o
```

You should see no output. That means it worked: you now have an object file, `drop_ping.o`, next to `drop_ping.c`.

What the flags do:

- `-target bpf` makes clang output eBPF bytecode rather than code for your CPU.
- `-O2` optimises the code, which keeps the verifier happy.
- `-g` keeps the type information (BTF) that describes our map to the loader, and lets bpftool show its contents in a readable way.
- `-I…` tells clang where to find some system headers on Debian.

### Check that ping works

Run:

```bash
ping -c 2 127.0.0.1
```

You should see, at the end of the output:

```
2 packets transmitted, 2 received, 0% packet loss
```

We ping the machine itself, on the loopback interface. Two packets sent, two received: before we load anything, ping works.

### Load and attach the program

Run:

```bash
sudo ip link set dev lo xdpgeneric obj drop_ping.o sec xdp
```

You should see no output.

This single command loads our program and attaches it to the loopback interface, `lo`. Behind it, a lot just happened: the program was loaded into the kernel, checked by the verifier, compiled into machine code by the JIT, and attached. We use generic XDP mode, `xdpgeneric`, which works on any interface, so it's perfect for a lab.

### Check that the program is attached to the interface

Run:

```bash
sudo ip link show dev lo
```

You should see the loopback interface, with an XDP program called `drop_ping` attached to it:

```
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 xdpgeneric qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    prog/xdp id 124 name drop_ping tag 5a6b6ab4389433ed jited
```

The last line is our program: `prog/xdp` says an XDP program is attached, followed by its ID, its name, and the word `jited`, which means it was compiled into native machine code. Your ID and tag will be different.

### Find the program in the kernel's list

Run:

```bash
sudo bpftool prog list name drop_ping
```

You should see:

```
124: xdp  name drop_ping  tag 5a6b6ab4389433ed  gpl
        loaded_at 2026-11-10T10:33:37+0000  uid 0
        xlated 272B  jited 165B  memlock 4096B  map_ids 6
        btf_id 92
```

Remember the list of programs we saw when setting up the environment? Our program is now part of it. `name drop_ping` filters the list down to our program, so it's easy to spot. bpftool shows its ID (the same as in `ip link`), its type (`xdp`), its size before and after JIT compilation (`xlated` and `jited`), and the ID of the map it uses (`map_ids`). If you run `sudo bpftool prog list` without the filter, you'll find it at the end of the list, because it's the newest program.

### Ping again

Run:

```bash
ping -c 3 127.0.0.1
```

You should see, at the end of the output:

```
3 packets transmitted, 0 received, 100% packet loss
```

Three packets sent, zero received. Our program is dropping every ping, right at the driver.

### Read the counter from the map

Run:

```bash
sudo bpftool map dump name drop_count
```

You should see:

```
[{
        "key": 0,
        "value": 3
    }
]
```

Slot zero of our map holds the number 3. That's our three pings, counted in the kernel and read from user space through the map.

### Remove the program

Run:

```bash
sudo ip link set dev lo xdpgeneric off
```

You should see no output. This detaches the program from the interface.

### Check that ping works again

Run:

```bash
ping -c 1 127.0.0.1
```

You should sfirst ping normally. Run:

```bash
ping -c 2 127.0.0.1
```

You should see `2 received`: pings from 127.0.0.1 still get through.

Then ping from 127.0.0.2, using `-I` to choose the source address. Run:

```bash
ping -c 2 -I 127.0.0.2 127.0.0.1
```

You should see `0 received, 100% packet loss`: only pings from 127.0.0.2 are dropped.
You should see `2 received`: pings from 127.0.0.1 still get through.

Then ping from 127.0.0.2, using `-I` to choose the source address. Run:

```bash
ping -c 2 -I 127.0.0.2 127.0.0.1
```

You should see `0 received, 100% packet loss`: only pings from 127.0.0.2 are dropped.
Ping works again. No reboot, nothing to clean up.

### Check that the program is gone

Run:

```bash
sudo bpftool prog list name drop_ping
```

You should see no output.

Nothing was using the program any more once it was detached, so the kernel unloaded it, together with its map. It's no longer in the list.

### Break it on purpose

Open `drop_ping_broken.c`. It's the same program, except that the check that the IP header fits inside the packet has been removed.

Compile it. Run:

```bash
clang -O2 -g -target bpf -I/usr/include/$(uname -m)-linux-gnu -c drop_ping_broken.c -o drop_ping_broken.o
```

You should see no output. The compiler is perfectly happy with this code.

Now try to load it. Run:

```bash
sudo bpftool prog load drop_ping_broken.o /sys/fs/bpf/drop_ping_broken
```

You should see the verifier's full log, ending with:

```
; if (ip->protocol != IPPROTO_ICMP) @ drop_ping_broken.c:24
11: (71) r1 = *(u8 *)(r1 +23)
invalid access to packet, off=23 size=1, R1(id=0,off=23,r=14)
R1 offset is outside of the packet
processed 12 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0
-- END PROG LOAD LOG --
libbpf: prog 'drop_ping': failed to load: -13
libbpf: failed to load object 'drop_ping_broken.o'
Error: failed to load object file
```

The verifier refused to load the program. The key lines are `invalid access to packet` and `R1 offset is outside of the packet`. The program tries to read byte 23 of the packet, the IP protocol field (`off=23`). But at that point, the verifier has only proven that the first 14 bytes exist, the Ethernet header (`r=14`). It found a path where the program could read past the end of the packet, so it rejected it. The kernel protected itself from our bug.

---

## 4. Go further

If you'd like to keep going, here are three ideas to try. Each one is a small change to `drop_ping.c`. Rebuild, reload and test as above, and remember to remove the program afterwards (`sudo ip link set dev lo xdpgeneric off`).

**Only drop pings from one IP address.** Compare the source address, `ip->saddr`, with the address you want to block. The IP header stores addresses in network byte order, so convert your address with `bpf_htonl`. For example, to drop pings from 127.0.0.2 only:

```c
if (ip->protocol != IPPROTO_ICMP || ip->saddr != bpf_htonl(0x7f000002))
    return XDP_PASS;
```

To test it, ping from that address with `-I`. The first ping should work, the second should be dropped:

```bash
ping -c 2 127.0.0.1
ping -c 2 -I 127.0.0.2 127.0.0.1
```

**Count pings per source address, with a hash map.** Change the map type to `BPF_MAP_TYPE_HASH`, give it more entries (for example 1024), and use the source address as the key. A hash map starts empty, so when the lookup returns nothing, add the first entry with `bpf_map_update_elem(&map, &key, &one, BPF_NOEXIST)`. bpftool shows the keys as numbers in network byte order: `16777343` is 127.0.0.1 and `33554559` is 127.0.0.2.

**Let pings through, but keep counting them.** Return `XDP_PASS` instead of `XDP_DROP` after updating the counter. Ping keeps working, and the map still counts every ping.

---

## Check everything at once

From the root of the repository:

```bash
./scripts/verify.sh
```

It runs every step above in order, checks the results, and ends with `ALL CHECKS PASSED`.

## Troubleshooting

| Problem | Fix |
|---|---|
| bpftrace says `tracepoint not found` | The kernel's tracing filesystem isn't mounted. Run `./scripts/mount-kernel-fs.sh` and try again. |
| `ip link show dev lo` only shows `prog/xdp id …`, without the name | Use `sudo`. Without privileges, the program's name and details are hidden. |
| `Operation not permitted` or `Permission denied` | Add `sudo` in front of the command. |
| Ping is still dropped after the exercises | A program is still attached. Run `sudo ip link set dev lo xdpgeneric off`. |

## Without a Codespace

Any Linux machine or virtual machine with a recent kernel works. Install these packages (Debian and Ubuntu names):

```bash
sudo apt-get install clang llvm libbpf-dev linux-libc-dev bpftool bpftrace iproute2 iputils-ping
```

On other distributions, you may not need the `-I/usr/include/$(uname -m)-linux-gnu` part of the clang command.

eBPF is a Linux kernel feature, so it doesn't run natively on macOS or Windows. Use a Linux virtual machine, or a privileged Linux container:

```bash
docker run --rm -it --privileged -v "$PWD":/lab -w /lab debian:trixie bash
```

Inside the container, you're root, and `sudo` isn't installed. Install it along with the other packages, so that every command works as written, including `sudo ls` in the bpftrace step:

```bash
apt-get update && apt-get install -y sudo clang llvm libbpf-dev linux-libc-dev bpftool bpftrace iproute2 iputils-ping
```

Then run `./scripts/mount-kernel-fs.sh` before you start.

## Instructor

Nico Vibert is a Principal Engineer at Isovalent, Cisco, specialising in Kubernetes networking and Cilium. </p><p>At Isovalent, part of Cisco, Nico helps organisations design, operate, and understand Kubernetes networking at scale, bridging network engineering and cloud native platforms. He led the development of two CNCF Kubernetes networking certifications: the Cilium Certified Associate (CCA) and the Certified Kubernetes Network Engineer (CKNE). He is the author or co-author of several books, including <i>Cilium Up and Running</i> (O'Reilly), with a CKNE study guide due in 2027. A regular speaker at KubeCon and Cisco Live, he has been named a Distinguished Speaker multiple times. Earlier in his career he worked as a network engineer and architect, holding the CCIE Routing and Switching certification. </p>

Check out my other courses on [LinkedIn Learning](https://www.linkedin.com/learning/instructors/nico-vibert?u=104).

[0]: # (Replace these placeholder URLs with actual course URLs)

[lil-course-url]: https://www.linkedin.com/learning/ebpf-essentials-build-and-run-your-first-ebpf-program
[lil-thumbnail-url]: https://media.licdn.com/dms/image/v2/D4D0DAQEpsnOn2-6fMQ/learning-public-crop_675_1200/B4DaIuudNPJkAY-/0/1796080261245?e=2147483647&v=beta&t=fozTO05QAtX3L5PssJ-L6XPw-3hpFfzaRyaprceEEM4

