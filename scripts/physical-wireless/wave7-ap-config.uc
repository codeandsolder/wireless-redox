// SPDX-License-Identifier: GPL-2.0-only
// Generate exactly one ordinary AP using the target UCI implementation.
// Credential JSON is read only from stdin; no secret-bearing result is printed.
import * as fs from 'fs';
import * as uci from 'uci';

function require(ok, message) {
	if (!ok)
		die(message + '\n');
}
let [directory, phy, frequency, channel, country, mode] = ARGV;
require(length(ARGV) == 6 && match(phy, /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/) &&
	match(frequency, /^[1-9][0-9]*$/) && match(channel, /^[1-9][0-9]*$/) &&
	match(country, /^[A-Z]{2}$/), 'invalid AP configuration identity');
frequency = int(frequency);
channel = int(channel);
let band;
if (channel <= 13 && frequency == 2407 + channel * 5)
	band = '2g';
else if (channel >= 182 && channel <= 196 && frequency == 4000 + channel * 5)
	band = '5g';
else if (frequency >= 5005 && frequency <= 5895 && frequency == 5000 + channel * 5)
	band = '5g';
else if ((channel == 2 && frequency == 5935) ||
	(channel <= 233 && frequency == 5950 + channel * 5))
	band = '6g';
require(band && (mode == 'HE20' || (mode == 'HT20' && band != '6g')),
	'unsupported single-link channel/mode combination');
let input;
try {
	input = json(fs.readfile('/dev/stdin'));
} catch (e) {
	die('invalid credential JSON\n');
}
function printable(s, min, max) {
	if (type(s) != 'string' || length(s) < min || length(s) > max)
		return false;
	for (let i = 0; i < length(s); i++) {
		let b = ord(s, i);
		if (b < 32 || b == 127)
			return false;
	}
	return true;
}
require(type(input) == 'object' && 'key' in input && 'ssid' in input &&
	printable(input.ssid, 1, 32) && printable(input.key, 8, 63),
	'expected SSID and SAE passphrase');
let has_group_rekey = 'wpa_group_rekey' in input;
require(length(keys(input)) == (has_group_rekey ? 3 : 2),
	'unexpected AP configuration field');
if (has_group_rekey)
	require(type(input.wpa_group_rekey) == 'int' &&
		input.wpa_group_rekey >= 30 && input.wpa_group_rekey <= 86400,
		'expected an integer group rekey interval from 30 to 86400 seconds');
require(fs.mkdir(directory, 0700), 'cannot create private UCI directory');
require(fs.mkdir(directory + '/delta', 0700), 'cannot create private UCI delta directory');
require(fs.writefile(directory + '/wireless', '') != null, 'cannot create private UCI package');
let ctx = uci.cursor(directory, directory + '/delta', '', { strict: true, print_errors: false });
require(ctx && ctx.load('wireless'), 'cannot load private UCI package');
let sections = {
	diag_radio: {
		'.type': 'wifi-device', type: 'mac80211', phy, band,
		channel: '' + channel, htmode: mode, country, disabled: '0',
	},
	diag_bss: {
		'.type': 'wifi-iface', device: 'diag_radio', ifname: 'wave7-diag-ap0',
		mode: 'ap', network: ['lan'], encryption: 'sae+ccmp',
		// Survey polling is unsupported; netifd otherwise enables it at 60s.
		ieee80211w: '2', bss_load_update_period: '0',
		ssid: input.ssid, key: input.key,
	},
};
if (has_group_rekey)
	sections.diag_bss.wpa_group_rekey = '' + input.wpa_group_rekey;
// OpenWrt enables BSS coloring and emits spatial reuse settings together.
// The diagnostic AP supports HE20 without those firmware controls.
if (mode == 'HE20')
	sections.diag_radio.he_bss_color_enabled = '0';
for (let name, options in sections) {
	require(ctx.set('wireless', name, options['.type']), 'cannot create UCI section');
	for (let key, value in options) {
		if (key != '.type')
			require(ctx.set('wireless', name, key, value), 'cannot set UCI option');
	}
}
require(ctx.commit('wireless'), 'private UCI commit failed');
// Reopen via the real parser; check exact semantic values, including the
// credentials and absence of unexpected sections/options.
let check = uci.cursor(directory, directory + '/delta', '', { strict: true, print_errors: false });
require(check && check.load('wireless'), 'cannot reload private UCI package');
let actual = check.get_all('wireless');
require(length(keys(actual)) == 2, 'unexpected UCI sections');
for (let name, options in sections) {
	let section = actual[name];
	require(type(section) == 'object', 'missing UCI section');
	for (let key, value in options) {
		let got = section[key];
		if (type(value) == 'array')
			require(type(got) == 'array' && length(got) == 1 && got[0] == value[0], 'UCI list mismatch');
		else
			require(got == value, 'UCI value mismatch');
	}
	for (let key in keys(section))
		require(substr(key, 0, 1) == '.' || key in options, 'unexpected UCI option');
}
printf('AP_CONFIG_RENDERED phy=%s frequency=%d channel=%d band=%s mode=%s country=%s\n',
	phy, frequency, channel, band, mode, country);
