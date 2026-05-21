.. SPDX-License-Identifier: GPL-2.0

=========================
netdevsim devlink support
=========================

This document describes the ``devlink`` features supported by the
``netdevsim`` device driver.

Parameters
==========

.. list-table:: Generic parameters implemented

   * - Name
     - Mode
   * - ``max_macs``
     - driverinit

The ``netdevsim`` driver also implements the following driver-specific
parameters.

.. list-table:: Driver-specific parameters implemented
   :widths: 5 5 5 85

   * - Name
     - Type
     - Mode
     - Description
   * - ``test1``
     - Boolean
     - driverinit
     - Test parameter used to show how a driver-specific devlink parameter
       can be implemented.

The ``netdevsim`` driver supports reloading via ``DEVLINK_CMD_RELOAD``

Regions
=======

The ``netdevsim`` driver exposes a ``dummy`` region as an example of how the
devlink-region interfaces work. A snapshot is taken whenever the
``take_snapshot`` debugfs file is written to.

Resources
=========

The ``netdevsim`` driver exposes resources to control the number of FIB
entries, FIB rule entries and nexthops that the driver will allow.

.. code:: shell

    $ devlink resource set netdevsim/netdevsim0 path /IPv4/fib size 96
    $ devlink resource set netdevsim/netdevsim0 path /IPv4/fib-rules size 16
    $ devlink resource set netdevsim/netdevsim0 path /IPv6/fib size 64
    $ devlink resource set netdevsim/netdevsim0 path /IPv6/fib-rules size 16
    $ devlink resource set netdevsim/netdevsim0 path /nexthops size 16
    $ devlink dev reload netdevsim/netdevsim0

Rate objects
============

The ``netdevsim`` driver supports rate objects management, which includes:

- registering/unregistering leaf rate objects per VF devlink port;
- creation/deletion node rate objects;
- setting tx_share and tx_max rate values for any rate object type;
- setting parent node for any rate object type.

Rate nodes and their parameters are exposed in ``netdevsim`` debugfs in RO mode.
For example created rate node with name ``some_group``:

.. code:: shell

    $ ls /sys/kernel/debug/netdevsim/netdevsim0/rate_groups/some_group
    rate_parent  tx_max  tx_share

Same parameters are exposed for leaf objects in corresponding ports directories.
For ex.:

.. code:: shell

    $ ls /sys/kernel/debug/netdevsim/netdevsim0/ports/1
    dev  ethtool  rate_parent  tx_max  tx_share

RDMA Simulation
===============

``netdevsim`` exposes a small RDMA simulator in each port's debugfs directory:

.. code:: shell

    /sys/kernel/debug/netdevsim/netdevsim0/ports/0/rdma/

This is not an RDMA core provider and does not register an ``ib_device``.
Instead, it recognizes test packets carried in TCP payloads and updates
debugfs counters. The simulated packet header is:

.. code:: c

    struct nsim_rdma_sim_hdr {
            __be32 magic;       /* 0x4e535244, "NSRD" */
            u8 op;              /* 1 = send, 2 = write, 3 = read */
            u8 flags;
            __be16 reserved;
            __be32 length;      /* payload bytes after this header, or 0 */
            __be32 rkey;
            __be64 remote_addr;
            __be32 immediate;
            __be32 reserved2;
    };

The following writable files control the simulator:

.. list-table::
   :widths: 30 70

   * - ``enabled``
     - Enable parsing of simulated RDMA packets on this receive port.
   * - ``drop_writes``
     - Consume valid write packets instead of passing them to the RX stack.
   * - ``zcrx_placement``
     - Copy write payloads into the port's ZCRX-backed page pool when one is
       configured.
   * - ``complete_tx_zcopy``
     - Complete managed TX zerocopy successfully when a simulated write is
       consumed.
   * - ``max_payload``
     - Drop simulated packets whose effective payload exceeds this byte limit.
       ``0`` disables the limit.
   * - ``rkey``
     - Required remote key. ``0`` accepts all keys.

Read-only counters in the same directory report received packets, operation
counts and bytes, bad packets, drops, ZCRX placement attempts and TX zerocopy
completions.

Driver-specific Traps
=====================

.. list-table:: List of Driver-specific Traps Registered by ``netdevsim``
   :widths: 5 5 90

   * - Name
     - Type
     - Description
   * - ``fid_miss``
     - ``exception``
     - When a packet enters the device it is classified to a filtering
       identifier (FID) based on the ingress port and VLAN. This trap is used
       to trap packets for which a FID could not be found
