"""Read DNS messages from a capture file, or record a new one."""

from . import wire

LAST_TIME = 253402300800  # the year 10000, past which a time can't be printed


class CaptureError(Exception):
    """A capture could not be made or read. The message is meant for the user."""


class PcapSource:
    """Iterate over the DNS messages in a pcap or pcapng file, one at a time."""

    def __init__(self, path):
        self.path = path
        self.frames = 0
        self.malformed = 0  # port 53 payloads that are not readable DNS
        self.unsupported = set()  # link types we can't decode

    def __iter__(self):
        from scapy.error import Scapy_Exception
        from scapy.utils import RawPcapReader

        streams = wire.TcpStreams()
        try:
            with RawPcapReader(str(self.path)) as reader:
                fraction = 1e-9 if getattr(reader, "nano", False) else 1e-6
                file_linktype = getattr(reader, "linktype", None)
                for data, meta in reader:
                    self.frames += 1
                    linktype = getattr(meta, "linktype", file_linktype)
                    if linktype not in wire.LINK_TYPES:
                        self.unsupported.add(linktype)
                        continue
                    segment = wire.decode_frame(linktype, data)
                    if segment is None:
                        continue
                    if segment.protocol == "TCP":
                        payloads = streams.feed(segment)
                    else:
                        payloads = (segment.payload,)
                    for payload in payloads:
                        try:
                            message = wire.parse_dns(payload)
                        except wire.DnsError:
                            self.malformed += 1
                            continue
                        message.timestamp = _timestamp(meta, fraction)
                        message.protocol = segment.protocol
                        message.src, message.sport = segment.src, segment.sport
                        message.dst, message.dport = segment.dst, segment.dport
                        yield message
        except FileNotFoundError:
            raise CaptureError(f"No such file: {self.path}") from None
        except (OSError, EOFError, Scapy_Exception) as error:
            raise CaptureError(f"Can't read {self.path}: {error}") from error


def _timestamp(meta, fraction):
    if hasattr(meta, "sec"):
        return meta.sec + meta.usec * fraction
    if meta.tshigh is None:  # pcapng blocks may have no time
        return 0.0
    time = ((meta.tshigh << 32) + meta.tslow) / meta.tsresol
    return time if time < LAST_TIME else 0.0


def capture_to_file(path, duration, interface=None):
    """Record port 53 traffic to a pcap file and return the packet count.

    Packets are written as they arrive, so memory use stays flat. The file is
    only touched once there is something to write.
    """
    from scapy.all import PcapWriter, sniff

    writer, count = None, 0

    def save(packet):
        nonlocal writer, count
        if writer is None:
            writer = PcapWriter(str(path), append=False, sync=True)
        writer.write(packet)
        count += 1

    try:
        sniff(filter="port 53", prn=save, store=False, timeout=duration, iface=interface)
    except (OSError, RuntimeError, ValueError, ImportError) as error:
        raise CaptureError(
            f"Capture failed: {error}\n"
            "Capturing needs root on Linux and macOS, or Npcap and an administrator "
            "terminal on Windows. To read an existing capture instead, use --pcap."
        ) from error
    finally:
        if writer is not None:
            writer.close()
    return count


def list_interfaces():
    """Return the names scapy accepts for --interface."""
    from scapy.all import conf

    return [(iface.name, iface.description or "") for iface in conf.ifaces.values()]
