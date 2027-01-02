"""Check the Stage project references and native binding contract without a device."""
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / 'entry/src/main'
CPP = MAIN / 'cpp'


def load(path):
    return json.loads(path.read_text())


def check_project():
    for pattern in ('*.json', '*.json5'):
        for path in ROOT.rglob(pattern):
            if not {'oh_modules', '.hvigor', 'build'}.intersection(path.parts):
                load(path)
    app = load(ROOT / 'AppScope/app.json5')['app']
    project = load(ROOT / 'build-profile.json5')
    module = load(MAIN / 'module.json5')['module']
    assert project['app']['products'][0]['compatibleSdkVersion'] == '5.0.0(12)'
    assert project['modules'][0]['name'] == module['name'] == 'entry'
    assert module['type'] == 'entry' and module['mainElement'] == 'EntryAbility'
    ability, = module['abilities']
    extensions = module['extensionAbilities']
    assert len(extensions) == 2
    extension, = (e for e in extensions if e['type'] == 'vpn')
    provider, = (e for e in extensions if e['type'] == 'form')
    assert provider['name'] == 'ConnectionFormAbility' and not provider['exported']
    assert f"class {provider['name']} extends FormExtensionAbility" in (MAIN / provider['srcEntry']).read_text()
    form_meta, = provider['metadata']
    assert form_meta == {'name': 'ohos.extension.form', 'resource': '$profile:form_config'}
    card, = load(MAIN / 'resources/base/profile/form_config.json')['forms']
    assert card['uiSyntax'] == 'arkts' and set(card['supportDimensions']) == {'2*2', '2*4'}
    card_source = (MAIN / card['src']).read_text()
    # The card only opens the app; it never starts or stops the VPN itself.
    assert "abilityName: 'EntryAbility'" in card_source and 'core.' not in card_source
    entry = (MAIN / ability['srcEntry']).read_text()
    service = (MAIN / extension['srcEntry']).read_text()
    assert ability['name'] == module['mainElement'] and ability['exported']
    assert extension['type'] == 'vpn' and not extension['exported']
    assert f"class {extension['name']} extends VpnExtensionAbility" in service
    shared = (MAIN / 'ets/Profile.ets').read_text()
    assert f"BUNDLE: string = '{app['bundleName']}'" in shared
    assert f"abilityName: '{extension['name']}'" in shared
    assert 'blockedApplications: [BUNDLE]' in service
    assert module['requestPermissions'] == [{'name': 'ohos.permission.INTERNET'}]
    profile = module['pages'].removeprefix('$profile:')
    page, = load(MAIN / f'resources/base/profile/{profile}.json')['src']
    ui = (MAIN / f'ets/{page}.ets').read_text()
    assert f"loadContent('{page}')" in entry and '@Entry' in ui and '@Component' in ui
    tabs = re.findall(r"\.tabBar\(this\.tab\((\d|this\.profileTab), '([^']+)', '[^']+'\)\)", ui)
    assert tabs == [('0', '首页'), ('1', '策略'), ('2', '请求'), ('3', '增强'), ('this.profileTab', '配置')]
    assert re.search(r'if \(this\.profileTab === 4\) \{\s*TabContent\(\) \{\s*Scroll\(\) \{ this\.enhancementPage\(\)', ui)
    assert 'this.tools()' in ui and 'this.showTools = true' in ui and 'this.connections()' in ui
    shortcuts = ui.split('  shortcuts() {', 1)[1].split('  private effectiveMode()', 1)[0]
    assert all(f"this.openTools('{page}')" in shortcuts for page in ('测试', '抓包', '诊断', '网络增强'))
    tests, tools = ui.split('  tests() {', 1)[1].split('  tools() {', 1)
    assert 'this.probePanel()' in tests and 'this.dnsLookup()' in tests and 'this.trace()' in tests
    assert 'DnsLabPanel({ sample: false' in tests and 'TunCapturePanel(' not in tests
    capture = tools.split("this.toolPage === '测试'", 1)[0]
    assert capture.index('TunCapturePanel(') < capture.index('DnsLabPanel({ sample: true')
    dns_policy = ui.split('  policyContents() {', 1)[1].split("this.policyPage === 'rules'", 1)[0]
    assert all(key not in dns_policy for key in ('openTools(', 'LabPanel(', 'CapturePanel(', 'dnsLookup('))
    live = (MAIN / 'ets/Live.ets').read_text()
    assert 'this.requestPanel()' in ui and 'view.requestCapture = captureState(s)' in live
    # The persistent heartbeat and card may not carry the one-shot request history.
    persistent_views = live + card_source + (MAIN / 'ets/form/CardPublisher.ets').read_text()
    assert all(key not in persistent_views for key in ('recentRequests', 'RequestSample', 'REQUEST_REPLY'))
    assert all(f's.counts.{kind}_connections' in live for kind in ('direct', 'proxied', 'rejected'))
    assert 'classifiedTotal(values) > 0' in live and '本次连接分布 / 未采样' in ui
    assert ui.count(".id('connection-switch')") == 1 and 'this.shortcuts()' in ui
    assert 'this.wideHome = Number(area.width) >= 900' in ui
    home = ui.split('  console() {', 1)[1].split('  homeControls() {', 1)[0]
    wide, narrow = home.split('} else {', 1)
    assert wide.count('Scroll()') == 2 and narrow.count('Scroll()') == 1
    for section in ('this.homeControls()', 'this.homeReadings()'):
        assert wide.count(section) == narrow.count(section) == 1
    assert all(f'this.active = {index};' in ui for index in ('1', '2', 'this.profileTab'))
    assert 'barPosition: BarPosition.End' in ui
    assert re.findall(r"this\.themeOption\('[^']+', '([^']+)'\)", ui) == ['light', 'dark', 'system']
    # PR validation runs before the shared faces are staged into the HAP module.
    # A missing asset or a Git LFS pointer must not silently fall back to system UI.
    shared_fonts = ROOT.parent / 'shared/fonts'
    for face in (shared_fonts / 'HYTangMeiRen55W.ttf', shared_fonts / 'ClashNextDisplay.ttf',
                 MAIN / 'resources/rawfile/Saira.ttf'):
        with face.open('rb') as stream:
            assert stream.read(4) in (b'\x00\x01\x00\x00', b'OTTO', b'true'), f'Invalid font: {face.name}'
    assert 'SIL OPEN FONT LICENSE' in (shared_fonts / 'ClashNextDisplay-OFL.txt').read_text().upper()
    colors = set(re.findall(r"\$r\('app\.color\.(\w+)'\)", ui + card_source))
    for variant in ('base', 'dark'):
        palette = load(MAIN / f'resources/{variant}/element/color.json')['color']
        assert colors <= {item['name'] for item in palette}

    native = load(ROOT / 'entry/build-profile.json5')['buildOption']['externalNativeOptions']
    assert native['abiFilters'] == ['arm64-v8a']
    assert (ROOT / 'entry' / native['path']).is_file()
    dep = load(ROOT / 'entry/oh-package.json5')['dependencies']['libclashnext.so']
    package_path = ROOT / 'entry' / dep.removeprefix('file:')
    package = load(package_path / 'oh-package.json5')
    assert package['name'] == 'libclashnext.so'
    for source in (ui, service):
        assert "import core from 'libclashnext.so'" in source
    worker = (MAIN / 'ets/ProfileSync.ets').read_text()
    assert 'core.syncProfile(' not in ui + service and 'new taskpool.Task(syncWorker,' in ui
    assert '@Concurrent\nexport function syncWorker(' in worker and 'core.syncProfile(' in worker
    assert 'core.syncPreferences(' not in ui + service and 'new taskpool.Task(preferenceSyncWorker,' in ui
    assert '@Concurrent\nexport function preferenceSyncWorker(' in worker and 'core.syncPreferences(' in worker
    assert 'core.moduleRemote(' not in ui + service and 'new taskpool.Task(remoteModuleWorker,' in ui
    assert '@Concurrent\nexport function remoteModuleWorker(' in worker and 'core.moduleRemote(' in worker
    assert 'core.manageCa(' not in ui + service and 'new taskpool.Task(certificateWorker, this.context.filesDir,' in ui
    assert '@Concurrent\nexport function certificateWorker(' in worker
    assert 'core.nodeList(' not in ui + service and 'new taskpool.Task(nodeListWorker,' in ui
    assert '@Concurrent\nexport function nodeListWorker(' in worker and 'core.nodeList(' in worker
    for method in ('subArtifact', 'profileConversion'):
        assert f'core.{method}(' not in ui + service and f'core.{method}(' in worker
    assert '@Concurrent\nexport function reviewedDocumentWorker(' in worker and 'new taskpool.Task(reviewedDocumentWorker,' in ui
    assert 'core.dnsLab(' not in ui + service and 'new taskpool.Task(dnsLabWorker,' in ui
    assert '@Concurrent\nexport function dnsLabWorker(' in worker and 'core.dnsLab(' in worker
    assert "core.manageCa(filesDir + '/local-certificate', encodeText(request))" in worker
    assert not any(e['type'] == 'backup' for e in extensions)
    calls = set(re.findall(r'\bcore\.(\w+)\(', ui + service + worker))
    decls = set(re.findall(r'export const (\w+):', (package_path / package['types']).read_text()))
    registered = set(re.findall(r'\.utf8name = "(\w+)"', (CPP / 'binding.c').read_text()))
    assert calls == decls == registered == {'inspect', 'selectionPreview', 'runtimeProfile', 'settingsProfile', 'diff', 'fields', 'patch', 'saveProfile', 'moduleLibrary', 'moduleRemote', 'nodeList', 'subArtifact', 'profileConversion', 'publishNodes', 'syncProfile', 'syncPreferences', 'profileBackup', 'preferencesBackup', 'documentIdentity', 'settingsFolder', 'publishPreferences', 'manageCa', 'sample', 'trace', 'prepare', 'bindHistory', 'start', 'stop', 'snapshot', 'setRequestCapture', 'tunNetwork', 'tunMeasurements', 'selectGroup', 'traceConnection', 'dnsQuery', 'dnsLab', 'clearDnsCache', 'bindTunCapture', 'tunCapture'}
    assert 'core.tunMeasurements(' in worker and 'core.tunMeasurements(' not in ui + service
    assert 'MeasurementPanel(' in tests and 'MeasurementPanel(' not in capture
    assert all(key not in persistent_views for key in ('tunMeasurements', 'MeasurementView', 'exit_requested'))
    assert service.index('core.start(fd)') < service.index('core.bindTunCapture(this.context.cacheDir, this.session)')
    assert 'core.tunCapture(' in worker and 'core.tunCapture(' not in ui + service
    assert all(key not in persistent_views for key in ('tunCapture', 'pcap_hex', 'TunCapture'))
    assert (service.index('readSelections(this.context.filesDir, this.selectionScope)')
            < service.index('verifiedLaunch(saved.launch(), expectedSelections, revisionOf)')
            < service.index('checkedMtu(this.mtu)') < service.index('core.prepare(profile, selections, this.mtu)')
            < service.index('saved.verify(this.checkedSnapshot().groups)')
            < service.index('vpnExtension.createVpnConnection(') < service.index('this.connection.create(config)')
            < service.index('core.start(fd)'))
    assert 'result.takeover.dns_enabled !== true' in service and 'result.takeover.tun_active !== true' in service
    assert "dnsAddresses: ['192.0.2.53', '2001:2:0:1::53']" in service
    assert 'isIPv6Accepted: true' in service and "address: '::', family: 2 }, prefixLength: 0" in service
    binding = (CPP / 'binding.c').read_text()
    assert 'setRequestCapture: (enabled: boolean) => boolean' in (package_path / package['types']).read_text()
    assert 'cn_tun_set_request_capture' in binding and 'cn_tun_set_request_capture' in (ROOT / 'tools/build-native.sh').read_text()
    for symbol in ('cn_module_library_json', 'cn_module_remote_json', 'cn_ca_manage_json', 'cn_preferences_sync_json',
                   'cn_node_list_json', 'cn_sub_artifact_json', 'cn_profile_conversion_json', 'cn_dns_lab_json'):
        assert f'owned_json(env, {symbol}(' in binding and symbol in (ROOT / 'tools/build-native.sh').read_text()
    for method in ('runtime', 'settings', 'fields', 'patch', 'diff', 'save', 'sync'):
        assert f'owned_json(env, cn_profile_{method}_json(' in binding
    assert 'runtimeProfile: (profile: ArrayBuffer, settings: ArrayBuffer) => string' in (package_path / package['types']).read_text()
    assert 'cn_profile_runtime_json(CN_FORMAT_CLASH, bytes, length, settings, settings_len)' in binding
    assert 'settings_len > 65536' in binding and 'cn_json_free(json)' in binding
    assert 'prepare: (profile: ArrayBuffer, selections: ArrayBuffer, mtu: number) => void' in (package_path / package['types']).read_text()
    assert 'selections_len > 65536' in binding and 'pump_prepare(bytes, length, selections, selections_len, (uint16_t)mtu)' in binding
    pump = (CPP / 'pump.c').read_text()
    symbol = 'cn_tun_open_with_protect_and_selections'
    assert symbol in (ROOT / 'tools/build-native.sh').read_text()
    assert re.search(symbol + r'\(\s*profile, length, NULL, 0, mtu, 0, NULL, NULL, selections, selections_len\)', pump)
    assert 'cn_tun_open(' not in pump and 'cn_tun_open_with_protect(' not in pump
    assert 'cn_profile_runtime_json' in (ROOT / 'tools/build-native.sh').read_text()
    assert re.findall(r"this\.dnsMode\('[^']+', '([^']+)'\)", ui) == ['follow', 'on', 'off']
    assert 'this.dnsPanel()' in ui and 'this.dnsEditable()' in ui and '清除上游' in ui
    advanced = re.findall(r"key: '([^']+)', hint:", ui.split('const DNS_FIELDS:', 1)[1].split('];', 1)[0])
    assert len(advanced) == len(set(advanced)) and set(advanced) == {
        'hosts', 'dns.direct-nameserver', 'dns.default-nameserver', 'dns.nameserver-policy',
        'dns.fake-ip-range', 'dns.fake-ip-range6', 'dns.fake-ip-filter', 'dns.listen',
        'dns.x-clashnext-exclude-simple-hostnames', 'dns.enable', 'dns.enhanced-mode'}
    editor = ui.split('  advancedDns() {', 1)[1].split('  dnsPanel() {', 1)[0]
    assert 'this.advancedDns()' in ui and 'this.saveAdvanced()' in editor and 'this.saveAdvanced(this.advancedText)' in editor
    assert '.accessibilityText(' in editor and 'this.dnsEditable()' in editor
    assert not any(key in editor for key in ('core.', 'replaceFile(', 'startVpn', 'this.publish(', 'this.dns.upstreams'))
    dns = ui.split('  private readDns()', 1)[1].split('  private beginEdit()', 1)[0]
    assert 'replaceFile(this.context.filesDir + DNS_SETTINGS, text)' in dns and 'this.offline()' in dns
    assert 'core.runtimeProfile(data, options)' in dns and 'this.inspect(runtime.bytes)' in dns
    assert not any(key in dns for key in ('PROFILE', 'saveProfile', 'syncProfile', 'this.publish('))
    launch = ui.split('  private async changeVpn(', 1)[1].split('  private trace()', 1)[0]
    assert 'replaceFile(this.context.cacheDir + PROFILE' not in launch
    assert (launch.index('sameBytes(source, current)') < launch.index('this.runtime(source, this.readDns())')
            < launch.index('this.selections?.matches(saved)')
            < launch.index('reviewedWant(runtime.bytes, runtime.routing, runtime.mtu, saved, this.sourceRevision, this.launchId)')
            < launch.index('replaceFile(this.context.cacheDir + RUNTIME, runtime.bytes)')
            < launch.index('startVpnExtensionAbility(want)'))
    assert 'runtimeRevision: revisionOf(runtime)' in shared and "['runtimeRevision']" in service
    # The running revision the UI reads back is the digest of bytes the extension verified and prepared.
    assert (service.index('core.prepare(profile, selections, this.mtu)') < service.index('this.runtimeRevision = expected')
            < service.index('view.runtimeRevision = this.runtimeRevision'))
    assert 'applyStatus(this.savedPreview, this.view, !!this.vpnError)' in ui
    assert (service.index('this.context.cacheDir + RUNTIME') < service.index('verifiedLaunch(readProfile(path), expected, revisionOf)')
            < service.index('fs.unlinkSync(path)') < service.index('core.prepare(profile, selections, this.mtu)'))
    assert 'selectionRevision: revisionOf(saved.launch())' in shared and "['selectionRevision']" in service
    assert 'saveSelections(' not in service + worker and 'readSelections(' not in worker
    assert 'core.trace(runtime.bytes,' in ui and 'DNS_SETTINGS' not in worker + service
    assert 'expected_len ? (const uint8_t *)expected : NULL' in binding
    assert 'saveProfile: (directory: string, profile: ArrayBuffer, expected: string) => string' in (package_path / package['types']).read_text()
    assert "this.context.filesDir + '/managed-profile'" in ui and 'managed-profile' not in service
    copy = ui.split('  private managedDir()', 1)[1].split('  private offline()', 1)[0]
    assert 'core.saveProfile(dir, bytes, expected)' in copy and 'ProfileSession.reopen(' in copy
    assert 'replaceFile(' not in copy and 'startVpnExtensionAbility' not in copy
    assert 'this.inspect(data)' in copy and 'core.diff(' in copy and 'PLAINTEXT' in copy
    assert 'key_len > 32' in binding and 'value_len > 1024' in binding
    assert 'offset != (size_t)offset' in binding and binding.count('length > 262144') >= 2
    assert 'fields: (draft: ArrayBuffer, offset: number) => string' in (package_path / package['types']).read_text()
    assert 'this.edit.resolve(apply, apply && this.offline()' in ui
    switch = ui.split('  private switchEnabled()', 1)[1].split('  private reviewVpn()', 1)[0]
    assert 'this.disconnecting() || (this.imported && !this.sampleOnly && !this.editing)' in switch
    assert launch.index('!this.switchEnabled()') < launch.index('startVpnExtensionAbility(want)')
    assert launch.index('reviewedSession !== this.observedSession') < launch.index('stopVpnExtensionAbility(VPN_WANT)')
    assert 'this.accept(data, false, true)' in ui and 'this.accept(data, save, !save)' in ui
    print('Stage entry, ArkUI tabs, VPN scope and N-API registration agree')


def check_sdk(api):
    vpn = (api / '@ohos.net.vpnExtension.d.ts').read_text()
    for function in ('startVpnExtensionAbility', 'stopVpnExtensionAbility', 'createVpnConnection'):
        assert re.search(r'function\s+' + function + r'\s*\(', vpn), function
    for pattern in (r'create\(config:\s*VpnConfig\):\s*Promise<number>',
                    r'destroy\(\):\s*Promise<void>', r'blockedApplications\?\s*:',
                    r'dnsAddresses\?\s*:', r'isIPv6Accepted\?\s*:'):
        assert re.search(pattern, vpn), pattern
    ability = (api / '@ohos.app.ability.VpnExtensionAbility.d.ts').read_text()
    for member in ('onCreate', 'onDestroy'):
        assert re.search(r'\b' + member + r'\s*\(', ability), member
    print('VPN lifecycle, connection and exclusion APIs found in the supplied SDK declarations')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api', type=Path)
    args = parser.parse_args()
    check_project()
    if args.api:
        check_sdk(args.api)
