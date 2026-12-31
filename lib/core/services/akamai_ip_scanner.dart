import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

/// Result of an Akamai IP port scan
class AkamaiScanResult {
  final String ip;
  final int port;
  final bool isOpen;
  final double? latencyMs;
  final String? errorMessage;
  final DateTime timestamp;

  AkamaiScanResult({
    required this.ip,
    required this.port,
    required this.isOpen,
    this.latencyMs,
    this.errorMessage,
    DateTime? timestamp,
  }) : timestamp = timestamp ?? DateTime.now();

  Map<String, dynamic> toMap() => {
        'ip': ip,
        'port': port,
        'isOpen': isOpen,
        'latencyMs': latencyMs,
        'errorMessage': errorMessage,
        'timestamp': timestamp.toIso8601String(),
      };
}

/// Configuration for the Akamai port scanner
class AkamaiScanConfig {
  final int port;
  final Duration timeout;
  final int maxWorkers;

  /// Sent when [sni] is empty. Dart cannot omit SNI and would send the IP.
  static const defaultSni = 'a248.e.akamai.net';

  /// SNI to send, the same one used in ShirOKhorshid.
  final String sni;

  /// Stop once this many addresses passed (0 = scan everything).
  final int stopAfter;

  /// Trusted roots; null uses the system roots.
  final SecurityContext? securityContext;

  const AkamaiScanConfig({
    this.port = 443,
    this.timeout = const Duration(seconds: 4),
    this.maxWorkers = 8,
    this.sni = '',
    this.stopAfter = 30,
    this.securityContext,
  });

  AkamaiScanConfig copyWith({
    int? port,
    Duration? timeout,
    int? maxWorkers,
  }) {
    return AkamaiScanConfig(
      port: port ?? this.port,
      timeout: timeout ?? this.timeout,
      maxWorkers: maxWorkers ?? this.maxWorkers,
      sni: sni,
      stopAfter: stopAfter,
      securityContext: securityContext,
    );
  }
}

/// Fast TCP port scanner for Akamai IPs (masscan-like behavior)
class AkamaiIpScanner {
  final AkamaiScanConfig config;
  bool _cancelled = false;

  AkamaiIpScanner({AkamaiScanConfig? config})
      : config = config ?? const AkamaiScanConfig();

  /// Cancel the current scan
  void cancel() {
    _cancelled = true;
  }

  /// Names ShirOKhorshid's core accepts on a fronting certificate.
  static const _akamaiNames = [
    'a248.e.akamai.net',
    'a.akamaized.net',
    'a.akamaized-staging.net',
    'a.akamaihd.net',
    'a.akamaihd-staging.net',
    'www.akamai.com',
  ];

  String get _sni =>
      config.sni.isEmpty ? AkamaiScanConfig.defaultSni : config.sni;

  /// TCP connect, TLS handshake, then certificate check
  Future<AkamaiScanResult> testPort(String ip) async {
    final stopwatch = Stopwatch()..start();
    try {
      final first = await _handshake(ip, _sni);
      final latency = stopwatch.elapsedMilliseconds.toDouble();
      final names = certificateNames(first.der);
      final matches = [_sni, ip, ..._akamaiNames]
          .where((n) => names.any((p) => _matches(p, n)));
      var ok = matches.isNotEmpty;
      // Dart ties verification to the SNI, so when the first handshake did not
      // verify, check the chain with a second one for the matched name.
      if (ok && !first.trusted) {
        ok = (await _handshake(ip, matches.first)).trusted;
      }
      return AkamaiScanResult(
        ip: ip,
        port: config.port,
        isOpen: ok,
        latencyMs: latency,
        errorMessage: ok ? null : 'Certificate not accepted',
      );
    } catch (e) {
      return AkamaiScanResult(
        ip: ip,
        port: config.port,
        isOpen: false,
        errorMessage: e.toString(),
      );
    }
  }

  Future<({Uint8List der, bool trusted})> _handshake(
      String ip, String host) async {
    final raw = await Socket.connect(ip, config.port, timeout: config.timeout);
    SecureSocket? tls;
    var trusted = true;
    try {
      tls = await SecureSocket.secure(
        raw,
        host: host,
        context: config.securityContext,
        onBadCertificate: (_) {
          trusted = false;
          return true;
        },
      ).timeout(config.timeout);
      return (der: tls.peerCertificate!.der, trusted: trusted);
    } finally {
      tls?.destroy();
      raw.destroy();
    }
  }

  static bool _matches(String pattern, String name) {
    if (!pattern.startsWith('*.')) return pattern == name;
    final dot = name.indexOf('.');
    return dot > 0 && name.substring(dot) == pattern.substring(1);
  }

  /// DNS and IPv4 entries of a DER certificate's subjectAltName
  static List<String> certificateNames(Uint8List der) {
    var i = 0;
    // Reads one tag-length header and leaves i at the start of the value.
    (int, int) header() {
      final tag = der[i++];
      var length = der[i++];
      if (length > 0x80) {
        var n = length & 0x7f;
        length = 0;
        while (n-- > 0) {
          length = (length << 8) | der[i++];
        }
      }
      return (tag, length);
    }

    const oid = [0x06, 0x03, 0x55, 0x1d, 0x11];
    for (var at = 0; at + oid.length < der.length; at++) {
      if (List.generate(5, (k) => der[at + k] == oid[k]).contains(false)) {
        continue;
      }
      i = at + oid.length;
      var (tag, length) = header();
      if (tag == 0x01) {
        i += length; // "critical" flag
        header();
      }
      final (_, total) = header();
      final end = i + total;
      final names = <String>[];
      while (i < end) {
        final (type, size) = header();
        final value = der.sublist(i, i += size);
        if (type == 0x82) names.add(String.fromCharCodes(value).toLowerCase());
        if (type == 0x87 && size == 4) names.add(value.join('.'));
      }
      return names;
    }
    return [];
  }

  /// Parse IP ranges and individual IPs from input text
  /// Supports: CIDR notation (e.g., 2.16.0.0/13) and individual IPs
  static List<String> parseIpInput(String input) {
    final ips = <String>[];
    final lines = input.split('\n');

    for (var line in lines) {
      line = line.trim();
      if (line.isEmpty || line.startsWith('#')) continue;

      if (line.contains('/')) {
        // CIDR notation - parse subnet
        try {
          ips.addAll(_generateIpsFromSubnet(line));
        } catch (_) {
          // Skip invalid subnet
        }
      } else {
        // Single IP
        if (_isValidIp(line)) {
          ips.add(line);
        }
      }
    }

    return ips.toSet().toList();
  }

  /// Generate list of IPs from a subnet in CIDR notation
  static List<String> _generateIpsFromSubnet(String subnet) {
    final parts = subnet.split('/');
    if (parts.length != 2) return [];

    final ipStr = parts[0];
    final prefixLength = int.tryParse(parts[1]);
    if (prefixLength == null || prefixLength < 0 || prefixLength > 32) {
      return [];
    }

    final ipParts = ipStr.split('.');
    if (ipParts.length != 4) return [];

    final octets = ipParts.map((p) => int.tryParse(p)).toList();
    if (octets.any((o) => o == null || o < 0 || o > 255)) return [];

    // Calculate network address
    int ipInt = 0;
    for (var i = 0; i < 4; i++) {
      ipInt = (ipInt << 8) | octets[i]!;
    }

    // Calculate number of hosts
    final hostBits = 32 - prefixLength;
    final numHosts = 1 << hostBits;

    // Network mask
    final netmask = ~((1 << hostBits) - 1) & 0xFFFFFFFF;
    final networkAddr = ipInt & netmask;

    // Generate IPs (excluding network and broadcast addresses for /31 and larger)
    final ips = <String>[];
    final start = prefixLength >= 31 ? 0 : 1;
    final end = prefixLength >= 31 ? numHosts : numHosts - 1;

    for (var i = start; i < end; i++) {
      final addr = networkAddr + i;
      final ip =
          '${(addr >> 24) & 0xFF}.${(addr >> 16) & 0xFF}.${(addr >> 8) & 0xFF}.${addr & 0xFF}';
      ips.add(ip);
    }

    return ips;
  }

  /// Validate an IP address
  static bool _isValidIp(String ip) {
    final parts = ip.split('.');
    if (parts.length != 4) return false;

    for (final part in parts) {
      final num = int.tryParse(part);
      if (num == null || num < 0 || num > 255) return false;
    }

    return true;
  }

  /// Scan multiple IPs concurrently with high-rate batching
  /// Returns a stream of progress updates as results complete
  Stream<AkamaiScanProgress> scanIps(List<String> ips) {
    final controller = StreamController<AkamaiScanProgress>();
    _cancelled = false;
    _runScan(ips, controller);
    return controller.stream;
  }

  Future<void> _runScan(
    List<String> ips,
    StreamController<AkamaiScanProgress> controller,
  ) async {
    if (ips.isEmpty) {
      await controller.close();
      return;
    }

    var next = 0;
    var completed = 0;
    final results = <AkamaiScanResult>[];
    final order = List.of(ips)..shuffle();
    final random = Random();
    bool done() =>
        _cancelled ||
        controller.isClosed ||
        (config.stopAfter > 0 && results.length >= config.stopAfter);

    Future<void> worker() async {
      while (!done() && next < order.length) {
        final ip = order[next++];
        await Future.delayed(Duration(milliseconds: random.nextInt(250)));
        final result = await testPort(ip);
        if (done()) return;
        completed++;
        if (result.isOpen) results.add(result);
        controller.add(AkamaiScanProgress(
          result: result,
          completed: completed,
          total: ips.length,
          openCount: results.length,
          openIps: List.unmodifiable(results),
        ));
      }
    }

    try {
      await Future.wait(
          List.generate(max(1, config.maxWorkers), (_) => worker()));
    } catch (e) {
      if (!controller.isClosed) controller.addError(e);
    } finally {
      if (!controller.isClosed) await controller.close();
    }
  }
}

/// Progress information for Akamai IP scans
class AkamaiScanProgress {
  final AkamaiScanResult? result;
  final int completed;
  final int total;
  final int openCount;
  final List<AkamaiScanResult> openIps;

  AkamaiScanProgress({
    this.result,
    required this.completed,
    required this.total,
    required this.openCount,
    required this.openIps,
  });

  double get progress => total > 0 ? completed / total : 0;
  int get remaining => total - completed;
  bool get isComplete => completed >= total;
  int get closedCount => completed - openCount;
}
