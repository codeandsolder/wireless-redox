// SPDX-License-Identifier: GPL-2.0-only
/* Linux ABI only. The Rust owner supplies the exact capability inventory,
 * scan policy and asynchronous request ownership. All published band
 * storage belongs to the wiphy allocation, including after device_del.
 */
#include <linux/etherdevice.h>
#include <net/cfg80211.h>
#include <net/regulatory.h>
#include <linux/skbuff.h>
#include <net/mac80211.h>

/*
 * Compile in the actual kernel/backports header context. No raw sk_buff
 * or ieee80211_tx_info pointer crosses this diagnostic boundary.
 */
u64 wireless_redox_probe_layout(void);

u64 wireless_redox_probe_layout(void)
{
	return (u64)sizeof(struct ieee80211_tx_info) << 32 |
	       sizeof_field(struct sk_buff, cb);
}

struct redox_channel {
	u32 frequency;
	u32 flags;
	s32 power;
	u16 number;
	u8 band;
	u8 reserved;
};

struct redox_reg_channel {
	struct redox_channel channel;
	s32 max_reg_power;
	s32 antenna_gain;
	u32 dfs_state;
	u32 cac_ms;
	s8 psd;
};

struct redox_rate {
	u32 flags;
	u16 bitrate;
	u16 value;
	u16 short_value;
};

/* IEEE wire fields, not copies of kernel-specific struct layouts. */
struct redox_legacy_caps {
	u8 ht_present, vht_present;
	u8 ht_factor, ht_density;
	u16 ht_cap;
	u32 vht_cap;
	u8 ht_mcs[16], vht_mcs[8];
};

struct redox_role_caps {
	u8 he_present, eht_present;
	u8 he_mac[6], he_phy[11], he_mcs[12], he_ppe[25];
	u8 he_6ghz[2];
	u8 eht_mac[2], eht_phy[9], eht_mcs[9], eht_ppe[32];
};

struct redox_scan_view {
	const void *interface;
	const u8 *ie;
	size_t ie_len;
	u32 channels;
	u32 ssids;
	u32 flags;
	u16 duration;
	u8 duration_mandatory;
	u8 no_cck;
	u8 scan_6ghz;
	u8 first_part;
	s8 tsf_link;
	u8 bssid[ETH_ALEN], mac[ETH_ALEN], mask[ETH_ALEN];
	u8 random_mac[ETH_ALEN];
	u8 rates_restricted;
	u32 hints;
};

struct redox_scan_ssid {
	u8 len;
	u8 data[32];
};

struct redox_scan_hint {
	u32 short_ssid;
	u32 channel;
	u8 bssid[ETH_ALEN];
	u8 short_ssid_valid;
	u8 unsolicited_probe;
	u8 psc_no_listen;
	s8 psd_20;
};

/* Value-only monitor chandef. No Linux channel or netdev pointer is
 * retained by the asynchronous Rust control worker. */
struct redox_monitor_channel {
	u32 primary, center, flags;
	s32 power, reg_power, antenna_gain;
	u16 width, number;
	u8 band, passive, radar, noht;
	u8 dfs_region;
	s8 psd;
};

struct redox_radio_ops {
	int (*scan)(const void *owner, struct cfg80211_scan_request *request,
		    const struct redox_scan_view *view);
	void (*abort)(const void *owner, const void *interface);
	int (*monitor_channel)(const void *owner, const void *interface,
			       const struct redox_monitor_channel *channel);
	void (*regulatory)(const void *owner, struct wiphy *wiphy,
			   const u8 *country, u8 initiator,
			   u8 dfs_region, u8 environment);
};

struct redox_band {
	struct ieee80211_supported_band band;
	struct ieee80211_channel channels[64];
	struct ieee80211_rate rates[32];
	struct ieee80211_sband_iftype_data iftype[5];
};

struct redox_radio {
	const void *owner;
	struct redox_radio_ops ops;
	u8 dfs_region, initiator, environment;
	u8 country[2];
	bool has_country;
	struct redox_band bands[3];
};

static int redox_scan(struct wiphy *wiphy, struct cfg80211_scan_request *req)
{
	struct redox_radio *radio = wiphy_priv(wiphy);
	unsigned int i;
	struct redox_scan_view view = {
		.interface = req->wdev,
		.ie = req->ie,
		.ie_len = req->ie_len,
		.channels = req->n_channels,
		.ssids = req->n_ssids,
		.flags = req->flags,
		.duration = req->duration,
		.duration_mandatory = req->duration_mandatory,
		.no_cck = req->no_cck,
		.scan_6ghz = req->scan_6ghz,
		.first_part = req->first_part,
		.tsf_link = req->tsf_report_link_id,
		.hints = req->n_6ghz_params,
	};

	memcpy(view.bssid, req->bssid, ETH_ALEN);
	memcpy(view.mac, req->mac_addr, ETH_ALEN);
	memcpy(view.mask, req->mac_addr_mask, ETH_ALEN);
	if (req->flags & NL80211_SCAN_FLAG_RANDOM_ADDR)
		get_random_mask_addr(view.random_mac, req->mac_addr,
				     req->mac_addr_mask);
	for (i = 0; i < req->n_channels; i++) {
		enum nl80211_band band = req->channels[i]->band;
		struct ieee80211_supported_band *sband = wiphy->bands[band];
		u32 full = GENMASK(sband->n_bitrates - 1, 0);

		if (req->rates[band] != full)
			view.rates_restricted = true;
	}
	return radio->ops.scan(radio->owner, req, &view);
}

static void redox_abort(struct wiphy *wiphy, struct wireless_dev *wdev)
{
	struct redox_radio *radio = wiphy_priv(wiphy);

	radio->ops.abort(radio->owner, wdev);
}

static void redox_regulatory(struct wiphy *wiphy, struct regulatory_request *req)
{
	struct redox_radio *radio = wiphy_priv(wiphy);

	radio->dfs_region = req ? req->dfs_region : NL80211_DFS_UNSET;
	radio->has_country = !!req;
	if (req) {
		memcpy(radio->country, req->alpha2, sizeof(radio->country));
		radio->initiator = req->initiator;
		radio->environment = req->country_ie_env;
	} else {
		radio->initiator = 0;
		radio->environment = 0;
	}
	if (req)
		radio->ops.regulatory(radio->owner, wiphy, (const u8 *)req->alpha2,
				     req->initiator, req->dfs_region,
				     req->country_ie_env);
	else
		radio->ops.regulatory(radio->owner, wiphy, NULL, 0, 0, 0);
}

static int redox_monitor_definition(struct wiphy *wiphy,
				    struct cfg80211_chan_def *def,
				    struct redox_monitor_channel *out)
{
	struct ieee80211_channel *primary = def->chan, *c;
	struct redox_monitor_channel req = {};
	u32 first, last, freq;

	/* Original monitor firmware path accepts contiguous unpunctured
	 * channels. Do not silently drop punctures or a second center. */
	if (!primary || primary->freq_offset || def->freq1_offset ||
	    def->center_freq2 || def->punctured || def->edmg.channels ||
	    def->edmg.bw_config || def->s1g_primary_2mhz)
		return -EINVAL;
	switch (def->width) {
	case NL80211_CHAN_WIDTH_20_NOHT: req.noht = true; fallthrough;
	case NL80211_CHAN_WIDTH_20: req.width = 20; break;
	case NL80211_CHAN_WIDTH_40: req.width = 40; break;
	case NL80211_CHAN_WIDTH_80: req.width = 80; break;
	case NL80211_CHAN_WIDTH_160: req.width = 160; break;
	case NL80211_CHAN_WIDTH_320: req.width = 320; break;
	default: return -EOPNOTSUPP;
	}
	if (!cfg80211_chandef_valid(def) ||
	    !cfg80211_chandef_usable(wiphy, def, IEEE80211_CHAN_DISABLED))
		return -EINVAL;
	switch (primary->band) {
	case NL80211_BAND_2GHZ: req.band = 0; break;
	case NL80211_BAND_5GHZ: req.band = 1; break;
	case NL80211_BAND_6GHZ: req.band = 2; break;
	default: return -EOPNOTSUPP;
	}
	req.dfs_region = ((struct redox_radio *)wiphy_priv(wiphy))->dfs_region;
	req.primary = primary->center_freq;
	req.number = primary->hw_value;
	req.center = def->center_freq1;
	req.power = primary->max_power;
	req.reg_power = primary->max_reg_power;
	req.antenna_gain = primary->max_antenna_gain;
	req.psd = S8_MAX;
	first = req.center - req.width / 2 + 10;
	last = req.center + req.width / 2 - 10;
	for (freq = first; freq <= last; freq += 20) {
		c = ieee80211_get_channel(wiphy, freq);
		if (!c || c->band != primary->band)
			return -EINVAL;
		req.power = min(req.power, c->max_power);
		req.reg_power = min(req.reg_power, c->max_reg_power);
		req.antenna_gain = min(req.antenna_gain, c->max_antenna_gain);
		req.flags |= c->flags;
		if (c->flags & IEEE80211_CHAN_PSD)
			req.psd = min(req.psd, c->psd);
		req.passive |= !!(c->flags & IEEE80211_CHAN_NO_IR);
		req.radar |= !!(c->flags & IEEE80211_CHAN_RADAR);
	}
	*out = req;
	return 0;
}

static int redox_monitor_channel(struct wiphy *wiphy, struct net_device *dev,
				 struct cfg80211_chan_def *def)
{
	struct redox_radio *radio = wiphy_priv(wiphy);
	struct redox_monitor_channel req;
	int ret;

	if (!(wiphy->interface_modes & BIT(NL80211_IFTYPE_MONITOR)) ||
	    (dev && (!dev->ieee80211_ptr ||
		     dev->ieee80211_ptr->wiphy != wiphy ||
		     dev->ieee80211_ptr->iftype != NL80211_IFTYPE_MONITOR)))
		return -EOPNOTSUPP;
	ret = redox_monitor_definition(wiphy, def, &req);
	if (ret)
		return ret;
	return radio->ops.monitor_channel(radio->owner,
			dev ? dev->ieee80211_ptr : NULL, &req);
}

int wireless_redox_monitor_revalidate(struct wiphy *wiphy,
				      const struct redox_monitor_channel *old,
				      struct redox_monitor_channel *out);
int wireless_redox_monitor_revalidate(struct wiphy *wiphy,
				      const struct redox_monitor_channel *old,
				      struct redox_monitor_channel *out)
{
	struct cfg80211_chan_def def = {};
	int ret;

	def.chan = ieee80211_get_channel(wiphy, old->primary);
	if (!def.chan || def.chan->hw_value != old->number)
		return -EINVAL;
	def.center_freq1 = old->center;
	switch (old->width) {
	case 20: def.width = old->noht ? NL80211_CHAN_WIDTH_20_NOHT :
					NL80211_CHAN_WIDTH_20; break;
	case 40: def.width = NL80211_CHAN_WIDTH_40; break;
	case 80: def.width = NL80211_CHAN_WIDTH_80; break;
	case 160: def.width = NL80211_CHAN_WIDTH_160; break;
	case 320: def.width = NL80211_CHAN_WIDTH_320; break;
	default: return -EINVAL;
	}
	ret = redox_monitor_definition(wiphy, &def, out);
	if (!ret && out->band != old->band)
		return -EINVAL;
	return ret;
}

static const struct cfg80211_ops redox_ops = {
	.scan = redox_scan,
	.abort_scan = redox_abort,
};
static const struct cfg80211_ops redox_monitor_ops = {
	.set_monitor_channel = redox_monitor_channel,
};
static const struct cfg80211_ops redox_mixed_ops = {
	.scan = redox_scan,
	.abort_scan = redox_abort,
	.set_monitor_channel = redox_monitor_channel,
};

int wireless_redox_wiphy_alloc(struct device *parent, const u8 *mac,
			       const void *owner, const struct redox_radio_ops *ops,
			       u8 roles, u32 tx_antennas, u32 rx_antennas,
			       u8 scan_ssids, u16 scan_ie,
			       bool random_scan, struct wiphy **output);
int wireless_redox_wiphy_band(struct wiphy *wiphy, u8 band,
			      const struct redox_channel *channels, u32 count,
			      const struct redox_rate *rates, u32 n_rates,
			      const struct redox_legacy_caps *legacy,
			      const struct redox_role_caps *caps, u8 roles);
int wireless_redox_wiphy_register(struct wiphy *wiphy);
void wireless_redox_wiphy_refresh_regulatory(struct wiphy *wiphy);
u32 wireless_redox_wiphy_channel_count(const struct wiphy *wiphy, u8 band);
int wireless_redox_wiphy_channel(const struct wiphy *wiphy, u8 band,
				 u32 index, struct redox_reg_channel *out);
void wireless_redox_wiphy_free(struct wiphy *wiphy, bool registered);
int wireless_redox_scan_channel(const struct cfg80211_scan_request *req,
			       u32 index, struct redox_channel *out);
int wireless_redox_scan_ssid(const struct cfg80211_scan_request *req,
			    u32 index, struct redox_scan_ssid *out);
int wireless_redox_scan_hint(const struct cfg80211_scan_request *req,
			    u32 index, struct redox_scan_hint *out);
u32 wireless_redox_scan_rates(const struct cfg80211_scan_request *req, u8 band);
void wireless_redox_scan_done(struct cfg80211_scan_request *req, bool aborted);
int wireless_redox_wiphy_bss(struct wiphy *wiphy, u32 frequency,
			    const u8 *frame, size_t length, s32 signal);

static const enum nl80211_iftype redox_roles[] = {
	NL80211_IFTYPE_STATION, NL80211_IFTYPE_AP,
	NL80211_IFTYPE_P2P_CLIENT, NL80211_IFTYPE_P2P_GO,
	NL80211_IFTYPE_MONITOR,
};

static const enum nl80211_band redox_bands[] = {
	NL80211_BAND_2GHZ, NL80211_BAND_5GHZ, NL80211_BAND_6GHZ,
};

int wireless_redox_wiphy_alloc(struct device *parent, const u8 *mac,
			       const void *owner, const struct redox_radio_ops *ops,
			       u8 roles, u32 tx_antennas, u32 rx_antennas,
			       u8 scan_ssids, u16 scan_ie,
			       bool random_scan, struct wiphy **output)
{
	struct redox_radio *radio;
	struct wiphy *wiphy;
	int i;

	*output = NULL;
	if (!is_valid_ether_addr(mac) || !roles || roles & ~0x1f || !tx_antennas || !rx_antennas)
		return -EINVAL;
	wiphy = wiphy_new(roles & BIT(4) ?
			(roles & 0xf ? &redox_mixed_ops : &redox_monitor_ops) :
			&redox_ops, sizeof(*radio));
	if (!wiphy)
		return -ENOMEM;
	radio = wiphy_priv(wiphy);
	radio->owner = owner;
	radio->ops = *ops;
	set_wiphy_dev(wiphy, parent);
	ether_addr_copy(wiphy->perm_addr, mac);
	for (i = 0; i < ARRAY_SIZE(redox_roles); i++)
		if (roles & BIT(i))
			wiphy->interface_modes |= BIT(redox_roles[i]);
	wiphy->available_antennas_tx = tx_antennas;
	wiphy->available_antennas_rx = rx_antennas;
	wiphy->signal_type = CFG80211_SIGNAL_TYPE_MBM;
	wiphy->max_scan_ssids = scan_ssids;
	wiphy->max_scan_ie_len = scan_ie;
	if (random_scan)
		wiphy->features |= NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR;
	wiphy->reg_notifier = redox_regulatory;
	*output = wiphy;
	return 0;
}

static void redox_caps_copy(struct redox_band *b, const struct redox_legacy_caps *c,
			    const struct redox_role_caps *caps, u8 roles)
{
	int i, n = 0;

	static_assert(sizeof(b->band.ht_cap.mcs) == sizeof(c->ht_mcs));
	static_assert(sizeof(b->band.vht_cap.vht_mcs) == sizeof(c->vht_mcs));
	static_assert(sizeof(b->iftype[0].he_cap.he_mcs_nss_supp) == sizeof(caps[0].he_mcs));
	static_assert(sizeof(b->iftype[0].eht_cap.eht_mcs_nss_supp) == sizeof(caps[0].eht_mcs));
	b->band.ht_cap.ht_supported = c->ht_present;
	b->band.ht_cap.cap = c->ht_cap;
	b->band.ht_cap.ampdu_factor = c->ht_factor;
	b->band.ht_cap.ampdu_density = c->ht_density;
	memcpy(&b->band.ht_cap.mcs, c->ht_mcs, sizeof(c->ht_mcs));
	b->band.vht_cap.vht_supported = c->vht_present;
	b->band.vht_cap.cap = c->vht_cap;
	memcpy(&b->band.vht_cap.vht_mcs, c->vht_mcs, sizeof(c->vht_mcs));
	for (i = 0; i < ARRAY_SIZE(redox_roles); i++) {
		struct ieee80211_sband_iftype_data *data;
		const struct redox_role_caps *r = &caps[i];

		if (!(roles & BIT(i)) || !r->he_present)
			continue;
		data = &b->iftype[n++];
		data->types_mask = BIT(redox_roles[i]);
		data->he_cap.has_he = true;
		memcpy(data->he_cap.he_cap_elem.mac_cap_info, r->he_mac, sizeof(r->he_mac));
		memcpy(data->he_cap.he_cap_elem.phy_cap_info, r->he_phy, sizeof(r->he_phy));
		memcpy(&data->he_cap.he_mcs_nss_supp, r->he_mcs, sizeof(r->he_mcs));
		memcpy(data->he_cap.ppe_thres, r->he_ppe, sizeof(r->he_ppe));
		memcpy(&data->he_6ghz_capa.capa, r->he_6ghz, sizeof(r->he_6ghz));
		data->eht_cap.has_eht = r->eht_present;
		memcpy(data->eht_cap.eht_cap_elem.mac_cap_info, r->eht_mac, sizeof(r->eht_mac));
		memcpy(data->eht_cap.eht_cap_elem.phy_cap_info, r->eht_phy, sizeof(r->eht_phy));
		memcpy(&data->eht_cap.eht_mcs_nss_supp, r->eht_mcs, sizeof(r->eht_mcs));
		memcpy(data->eht_cap.eht_ppe_thres, r->eht_ppe, sizeof(r->eht_ppe));
	}
	_ieee80211_set_sband_iftype_data(&b->band, b->iftype, n);
}

int wireless_redox_wiphy_band(struct wiphy *wiphy, u8 band,
			      const struct redox_channel *channels, u32 count,
			      const struct redox_rate *rates, u32 n_rates,
			      const struct redox_legacy_caps *legacy,
			      const struct redox_role_caps *caps, u8 roles)
{
	struct redox_radio *radio = wiphy_priv(wiphy);
	struct redox_band *b;
	u32 i;

	if (band >= ARRAY_SIZE(redox_bands))
		return -EINVAL;
	b = &radio->bands[band];
	if (wiphy->bands[redox_bands[band]] || !count ||
	    count > ARRAY_SIZE(b->channels) || !n_rates ||
	    n_rates > ARRAY_SIZE(b->rates) || !roles || roles & ~0x1f)
		return -EINVAL;
	if (band == 2 && (legacy->ht_present || legacy->vht_present))
		return -EINVAL;
	for (i = 0; i < ARRAY_SIZE(redox_roles); i++) {
		if (!(roles & BIT(i)))
			continue;
		if ((band == 2 || caps[i].eht_present) && !caps[i].he_present)
			return -EINVAL;
	}
	for (i = 0; i < count; i++) {
		if (channels[i].band != band || channels[i].frequency % 1000)
			return -EINVAL;
		b->channels[i].band = redox_bands[band];
		b->channels[i].center_freq = channels[i].frequency / 1000;
		b->channels[i].hw_value = channels[i].number;
		b->channels[i].flags = channels[i].flags;
		b->channels[i].max_power = channels[i].power;
	}
	for (i = 0; i < n_rates; i++) {
		b->rates[i].flags = rates[i].flags;
		b->rates[i].bitrate = rates[i].bitrate;
		b->rates[i].hw_value = rates[i].value;
		b->rates[i].hw_value_short = rates[i].short_value;
	}
	b->band.channels = b->channels;
	b->band.n_channels = count;
	b->band.bitrates = b->rates;
	b->band.n_bitrates = n_rates;
	redox_caps_copy(b, legacy, caps, roles);
	wiphy->bands[redox_bands[band]] = &b->band;
	return 0;
}

u32 wireless_redox_wiphy_channel_count(const struct wiphy *wiphy, u8 band)
{
	const struct ieee80211_supported_band *b;

	if (band >= ARRAY_SIZE(redox_bands))
		return 0;
	b = wiphy->bands[redox_bands[band]];
	return b ? b->n_channels : 0;
}

int wireless_redox_wiphy_channel(const struct wiphy *wiphy, u8 band,
				 u32 index, struct redox_reg_channel *out)
{
	const struct ieee80211_channel *c;
	const struct ieee80211_supported_band *b;

	if (band >= ARRAY_SIZE(redox_bands))
		return -EINVAL;
	b = wiphy->bands[redox_bands[band]];
	if (!b || index >= b->n_channels)
		return -EINVAL;
	c = &b->channels[index];
	*out = (struct redox_reg_channel) {
		.channel = {
			.frequency = c->center_freq * 1000 + c->freq_offset,
			.flags = c->flags,
			.power = c->max_power,
			.number = c->hw_value,
			.band = band,
		},
		.max_reg_power = c->max_reg_power,
		.antenna_gain = c->max_antenna_gain,
		.dfs_state = c->dfs_state,
		.cac_ms = c->dfs_cac_ms,
		.psd = c->psd,
	};
	return 0;
}

int wireless_redox_wiphy_register(struct wiphy *wiphy)
{
	return wiphy_register(wiphy);
}

void wireless_redox_wiphy_refresh_regulatory(struct wiphy *wiphy)
{
	struct redox_radio *radio = wiphy_priv(wiphy);

	wiphy_lock(wiphy);
	radio->ops.regulatory(radio->owner, wiphy,
			radio->has_country ? radio->country : NULL,
			radio->initiator, radio->dfs_region, radio->environment);
	wiphy_unlock(wiphy);
}

void wireless_redox_wiphy_free(struct wiphy *wiphy, bool registered)
{
	if (registered)
		wiphy_unregister(wiphy);
	wiphy_free(wiphy);
}

int wireless_redox_scan_channel(const struct cfg80211_scan_request *req,
			       u32 index, struct redox_channel *out)
{
	const struct ieee80211_channel *channel;
	u8 band;

	if (index >= req->n_channels)
		return -EINVAL;
	channel = req->channels[index];
	for (band = 0; band < ARRAY_SIZE(redox_bands); band++)
		if (channel->band == redox_bands[band])
			break;
	if (band == ARRAY_SIZE(redox_bands))
		return -EINVAL;
	*out = (struct redox_channel) {
		.frequency = channel->center_freq * 1000 + channel->freq_offset,
		.flags = channel->flags,
		.power = channel->max_power,
		.number = channel->hw_value,
		.band = band,
	};
	return 0;
}

int wireless_redox_scan_ssid(const struct cfg80211_scan_request *req,
			    u32 index, struct redox_scan_ssid *out)
{
	const struct cfg80211_ssid *ssid;

	if (index >= req->n_ssids)
		return -EINVAL;
	ssid = &req->ssids[index];
	if (ssid->ssid_len > sizeof(out->data))
		return -EINVAL;
	out->len = ssid->ssid_len;
	memcpy(out->data, ssid->ssid, ssid->ssid_len);
	return 0;
}

int wireless_redox_scan_hint(const struct cfg80211_scan_request *req,
			    u32 index, struct redox_scan_hint *out)
{
	const struct cfg80211_scan_6ghz_params *hint;

	if (index >= req->n_6ghz_params)
		return -EINVAL;
	hint = &req->scan_6ghz_params[index];
	if (hint->channel_idx >= req->n_channels)
		return -EINVAL;
	*out = (struct redox_scan_hint) {
		.short_ssid = hint->short_ssid,
		.channel = hint->channel_idx,
		.short_ssid_valid = hint->short_ssid_valid,
		.unsolicited_probe = hint->unsolicited_probe,
		.psc_no_listen = hint->psc_no_listen,
		.psd_20 = hint->psd_20,
	};
	memcpy(out->bssid, hint->bssid, ETH_ALEN);
	return 0;
}

u32 wireless_redox_scan_rates(const struct cfg80211_scan_request *req, u8 band)
{
	return band < ARRAY_SIZE(redox_bands) ? req->rates[redox_bands[band]] : 0;
}

void wireless_redox_scan_done(struct cfg80211_scan_request *req, bool aborted)
{
	struct cfg80211_scan_info info = { .aborted = aborted };

	cfg80211_scan_done(req, &info);
}

int wireless_redox_wiphy_bss(struct wiphy *wiphy, u32 frequency,
			    const u8 *frame, size_t length, s32 signal)
{
	struct ieee80211_channel *channel;
	struct cfg80211_bss *bss;

	if (frequency % 1000 || length < 36)
		return -EINVAL;
	channel = ieee80211_get_channel(wiphy, frequency / 1000);
	if (!channel)
		return -EINVAL;
	bss = cfg80211_inform_bss_frame(wiphy, channel,
				      (struct ieee80211_mgmt *)frame, length,
				      signal, GFP_KERNEL);
	if (!bss)
		return -EINVAL;
	cfg80211_put_bss(wiphy, bss);
	return 0;
}
