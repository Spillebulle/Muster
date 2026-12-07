# Scanning with Muster

How a scan works and what the device list lets you do with it. How the engine is put together is in
[`architecture.md`](architecture.md).

## What a scan asks

The arrow at the right of the **Scan** button opens what a scan does: whether to identify devices, which services to
ask about, and how many probes a second. It stays open while you set it, and closes when you click outside it or press
**Scan** at its foot. The settings are the same as the Scanning page under **Settings**, they are remembered, and a scan
already running keeps the settings it started with.

Everything that touches a device past identification is off until you turn it on. A DHCP DISCOVER asks every server on
the link to reserve an address (nothing takes the offer, and it is given back within seconds), and the SMB, NFS and SSH
questions leave a line in somebody's log where a datagram does not.

Two settings that ask nothing of the devices are on. **Listen for devices** sends nothing: it sits on the ports the
discovery protocols use for the length of the scan and writes down who speaks, which is how the quiet devices are found.
**Ask this network for names** puts one reverse lookup per address to your own router, which names devices that took a
lease and went to sleep. It is never sent to a resolver beyond your own network.

## What a device serves

Every badge is a service that answered, not an open port and not a guess from a vendor. The DNS question is
`version.bind`, which a name server answers out of itself; where a server ignores that, the fallback asks for
`localhost` and nothing else, because a question put to somebody else's resolver must not carry anything about the
network being scanned. Nothing is opened, listed or authenticated: the SMB and NFS questions are each protocol's own
opening move, and the SSH one sends nothing and reads the line the server volunteers.

## What each device is

The kind comes from the services a device advertises over mDNS and UPnP, then the model it names for itself, then the
ports it answers on, then who made its hardware, and last what network card is inside it. Two of the questions go to the
whole network at once, because many devices answer a question broadcast to the link and ignore it addressed to them
alone. The machine you are sitting at is on the list too, named for what it is.

A device's name is never a clue: `HP-Printer` is usually a printer and `daves-old-printer-pc` is a desktop. A device
that says nothing for itself is left as unknown, because a blank row is the honest answer.

## What counts as found

A device that refuses a connection has proved it is there as surely as one that accepts it, which is how Muster sees
the many machines that ignore ping. A device that speaks has proved it is there without being asked: a television
announcing itself over SSDP, a printer answering WS-Discovery, a phone looking for its Chromecast. Those go on the list
with the protocol that found them written against the row.

Silence proves nothing. An address that never answered is not reported as empty, a port that never answered is reported
as filtered rather than closed, and the status bar names anything the sweep could not do. A reverse lookup names a
device Muster found but never puts a row on the list by itself.

## Finding, sorting and resizing

Devices appear as they answer, so a large range fills as it goes. The filter matches address, name, hardware address,
vendor and kind. The range field takes anything shaped like `10.0.0.0/24`; leave it empty and Muster sweeps the network
this machine is on and nothing beyond it.

Every column heading sorts; click again to reverse. Addresses sort as numbers, so `.9` comes before `.10`. Drag the line
between two headings to resize a column, and double click it to put the column back. The widths are remembered.

## Marking devices, and doing something with them

Every row has a box at its left, and the box in the heading marks everything the filter is showing.

**Copy** takes one column of the marked devices to the clipboard, one value per line: addresses for a firewall rule,
hardware addresses for DHCP reservations, or the whole row tab separated for a spreadsheet.

**Actions** pings the marked devices once, pings them until you stop, or scans their ports one device at a time, so two
scans never split the rate limiter's budget. With nothing marked, both menus act on every device the filter is showing,
and say so.

## Conduct

Muster is a tool for a network you are on. The default target is the prefix this machine sits in, never anything beyond
the link, and scanning something else is a deliberate act. Muster identifies services: it does not authenticate to
them, does not try credentials, and carries nothing meant to make anything crash. Nothing about your network leaves the
machine.
