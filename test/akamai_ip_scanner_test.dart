import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import 'package:rdnbenet/core/services/akamai_ip_scanner.dart';

void main() {
  late Directory dir;
  late SecurityContext trust;
  final hellos = <String>[];

  void ssl(String cmd) {
    final r = Process.runSync('sh', ['-c', cmd], workingDirectory: dir.path);
    if (r.exitCode != 0) throw r.stderr;
  }

  Future<int> serve(String san) async {
    ssl('openssl req -newkey rsa:2048 -nodes -keyout k.pem -out r.pem -subj /CN=t && '
        'echo subjectAltName=DNS:$san > e && openssl x509 -req -in r.pem -CA ca.pem '
        '-CAkey cak.pem -set_serial 2 -days 2 -extfile e -out c.pem');
    final ctx = SecurityContext()
      ..useCertificateChain('${dir.path}/c.pem')
      ..usePrivateKey('${dir.path}/k.pem');
    final s = await SecureServerSocket.bind('127.0.0.1', 0, ctx);
    s.listen((c) => c.drain<void>().catchError((_) {}), onError: (_) {});
    return s.port;
  }

  Future<bool> check(int port, {String sni = '', bool trusted = true}) async =>
      (await AkamaiIpScanner(
        config: AkamaiScanConfig(
            port: port, sni: sni, securityContext: trusted ? trust : null),
      ).testPort('127.0.0.1'))
          .isOpen;

  setUpAll(() async {
    dir = Directory.systemTemp.createTempSync();
    ssl('openssl req -x509 -newkey rsa:2048 -nodes -keyout cak.pem -out ca.pem -days 2 -subj /CN=ca');
    trust = SecurityContext()..setTrustedCertificates('${dir.path}/ca.pem');
  });

  test('accepts a trusted Akamai certificate, with a custom or default SNI', () async {
    final p = await serve('a248.e.akamai.net');
    expect(await check(p), true);
    expect(await check(p, sni: 'python.org'), true);
  });

  test('rejects untrusted chain and foreign names', () async {
    expect(await check(await serve('a248.e.akamai.net'), trusted: false), false);
    expect(await check(await serve('blocked.example')), false);
  });

  test('rejects an open port without TLS', () async {
    final s = await ServerSocket.bind('127.0.0.1', 0);
    s.listen((c) => c.destroy());
    expect(await check(s.port), false);
  });

  test('never sends the IP address as SNI', () async {
    final s = await ServerSocket.bind('127.0.0.1', 0);
    s.listen((c) => c.listen((d) {
          hellos.add(String.fromCharCodes(d));
          c.destroy();
        }));
    await check(s.port);
    expect(hellos.first.contains('127.0.0.1'), false);
    expect(hellos.first.contains('a248.e.akamai.net'), true);
    await check(s.port, sni: 'python.org');
    expect(hellos.last.contains('python.org'), true);
  });

  test('removes duplicate addresses from overlapping ranges', () async {
    expect(AkamaiIpScanner.parseIpInput('10.0.0.0/30\n10.0.0.1').length, 2);
  });

  test('stops after enough results', () async {
    final p = await serve('a248.e.akamai.net');
    final last = await AkamaiIpScanner(
      config: AkamaiScanConfig(
          port: p, securityContext: trust, stopAfter: 2, maxWorkers: 3),
    ).scanIps(List.filled(12, '127.0.0.1')).last;
    expect(last.openCount, 2);
    expect(last.completed < 12, true);
  });
}
