<!--
  Copyright (C) 2022 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<template>
  <cv-grid fullWidth>
    <cv-row>
      <cv-column class="page-title">
        <h2>{{ $t("settings.title") }}</h2>
      </cv-column>
    </cv-row>
    <cv-row v-if="error.getConfiguration">
      <cv-column>
        <NsInlineNotification
          kind="error"
          :title="$t('action.get-configuration')"
          :description="error.getConfiguration"
          :showCloseButton="false"
        />
      </cv-column>
    </cv-row>
    <cv-row>
      <cv-column>
        <cv-tile light>
          <cv-form @submit.prevent="configureModule">
            <cv-text-input
              :label="$t('settings.gitea_fqdn')"
              placeholder="gitea.example.org"
              v-model.trim="host"
              class="mg-bottom"
              :invalid-message="$t(error.host)"
              :disabled="loading.getConfiguration || loading.configureModule"
              ref="host"
            >
            </cv-text-input>
            <cv-toggle
              value="letsEncrypt"
              :label="$t('settings.lets_encrypt')"
              v-model="isLetsEncryptEnabled"
              :disabled="loading.getConfiguration || loading.configureModule"
              class="mg-bottom"
            >
              <template slot="text-left">{{
                $t("settings.disabled")
              }}</template>
              <template slot="text-right">{{
                $t("settings.enabled")
              }}</template>
            </cv-toggle>
            <cv-toggle
              value="httpToHttps"
              :label="$t('settings.http_to_https')"
              v-model="isHttpToHttpsEnabled"
              :disabled="loading.getConfiguration || loading.configureModule"
              class="mg-bottom"
            >
              <template slot="text-left">{{
                $t("settings.disabled")
              }}</template>
              <template slot="text-right">{{
                $t("settings.enabled")
              }}</template>
            </cv-toggle>
            <div class="setup-settings">
              <h3>{{ $t("settings.setup_title") }}</h3>
              <p class="section-description">
                {{ $t("settings.setup_description") }}
              </p>
              <template v-if="setupModeState === 'pending'">
                <label class="bx--label">
                  {{ $t("settings.setup_choice") }}
                </label>
                <cv-radio-group vertical>
                  <cv-radio-button
                    v-model="setupMode"
                    value="managed"
                    :label="$t('settings.setup_managed')"
                    :disabled="
                      loading.getConfiguration || loading.configureModule
                    "
                    ref="setup_mode"
                  ></cv-radio-button>
                  <p class="setup-help">
                    {{ $t("settings.setup_managed_help") }}
                  </p>
                  <cv-radio-button
                    v-model="setupMode"
                    value="manual"
                    :label="$t('settings.setup_manual')"
                    :disabled="
                      loading.getConfiguration || loading.configureModule
                    "
                  ></cv-radio-button>
                  <p class="setup-help">
                    {{ $t("settings.setup_manual_help") }}
                  </p>
                </cv-radio-group>
                <p v-if="error.setup_mode" class="setup-error">
                  {{ $t(error.setup_mode) }}
                </p>
              </template>
              <template v-else>
                <p>
                  <strong>{{ $t(`settings.setup_${setupMode}`) }}</strong>
                </p>
                <p class="setup-help setup-help-locked">
                  {{ $t(`settings.setup_${setupMode}_help`) }}
                </p>
                <p class="field-help setup-locked">
                  {{ $t("settings.setup_mode_locked") }}
                </p>
              </template>
              <NsInlineNotification
                v-if="setupMode === 'manual'"
                kind="warning"
                :title="$t('settings.setup_manual_warning_title')"
                :description="$t('settings.setup_manual_warning')"
                :showCloseButton="false"
              />
            </div>
            <div v-if="setupMode === 'managed'" class="ad-settings">
              <h3>{{ $t("settings.ad_title") }}</h3>
              <p class="section-description">
                {{ $t("settings.ad_description") }}
              </p>
              <cv-toggle
                value="adAuthentication"
                :label="$t('settings.ad_enabled')"
                v-model="isAdEnabled"
                :disabled="loading.getConfiguration || loading.configureModule"
                class="mg-bottom"
              >
                <template slot="text-left">{{
                  $t("settings.disabled")
                }}</template>
                <template slot="text-right">{{
                  $t("settings.enabled")
                }}</template>
              </cv-toggle>
              <template v-if="isAdEnabled">
                <NsInlineNotification
                  v-if="error.listUserDomains"
                  kind="error"
                  :title="$t('action.list-user-domains')"
                  :description="error.listUserDomains"
                  :showCloseButton="false"
                  class="mg-bottom"
                />
                <NsComboBox
                  v-model="adDomain"
                  :options="adDomains"
                  auto-highlight
                  :title="$t('settings.ad_domain')"
                  :label="$t('settings.ad_domain_placeholder')"
                  :invalid-message="$t(error.ad_domain)"
                  :disabled="
                    loading.getConfiguration ||
                    loading.configureModule ||
                    loading.listUserDomains
                  "
                  class="mg-bottom"
                  ref="ad_domain"
                >
                </NsComboBox>
                <cv-text-input
                  :label="$t('settings.ad_user_group')"
                  placeholder="gitea-user"
                  v-model.trim="adUserGroup"
                  class="mg-bottom"
                  :invalid-message="$t(error.ad_user_group)"
                  :disabled="
                    loading.getConfiguration || loading.configureModule
                  "
                  ref="ad_user_group"
                >
                </cv-text-input>
                <p class="field-help">
                  {{ $t("settings.ad_user_group_help") }}
                </p>
                <cv-text-input
                  :label="$t('settings.ad_admin_group')"
                  placeholder="gitea-admin"
                  v-model.trim="adAdminGroup"
                  class="mg-bottom"
                  :invalid-message="$t(error.ad_admin_group)"
                  :disabled="
                    loading.getConfiguration || loading.configureModule
                  "
                  ref="ad_admin_group"
                >
                </cv-text-input>
                <p class="field-help">
                  {{ $t("settings.ad_admin_group_help") }}
                </p>
                <cv-text-input
                  :label="$t('settings.ad_user_search_base')"
                  :placeholder="$t('settings.ad_user_search_base_placeholder')"
                  v-model.trim="adUserSearchBase"
                  class="mg-bottom"
                  :invalid-message="$t(error.ad_user_search_base)"
                  :disabled="
                    loading.getConfiguration || loading.configureModule
                  "
                  ref="ad_user_search_base"
                >
                </cv-text-input>
                <p class="field-help">
                  {{ $t("settings.ad_user_search_base_help") }}
                </p>
                <cv-toggle
                  value="adNestedGroups"
                  :label="$t('settings.ad_nested_groups')"
                  v-model="adNestedGroups"
                  :disabled="
                    loading.getConfiguration || loading.configureModule
                  "
                  class="mg-bottom"
                >
                  <template slot="text-left">{{
                    $t("settings.disabled")
                  }}</template>
                  <template slot="text-right">{{
                    $t("settings.enabled")
                  }}</template>
                </cv-toggle>
                <p class="field-help">
                  {{ $t("settings.ad_nested_groups_help") }}
                </p>
              </template>
            </div>
            <cv-accordion
              v-if="setupModeState === 'managed'"
              class="maxwidth recovery-settings mg-bottom"
              @change="recoveryAccordionChanged"
            >
              <cv-accordion-item>
                <template slot="title">
                  {{ $t("settings.recovery_title") }}
                </template>
                <template slot="content">
                  <p class="section-description recovery-description">
                    {{ $t("settings.recovery_description") }}
                  </p>
                  <cv-skeleton-text
                    v-if="loading.getRecoveryCredentials"
                    :paragraph="true"
                    :line-count="3"
                  ></cv-skeleton-text>
                  <template v-else>
                    <NsInlineNotification
                      v-if="error.getRecoveryCredentials"
                      kind="error"
                      :title="$t('action.get-recovery-credentials')"
                      :description="error.getRecoveryCredentials"
                      :showCloseButton="false"
                      class="mg-bottom"
                    />
                    <NsInlineNotification
                      v-if="recoveryPasswordRotated"
                      kind="success"
                      :title="$t('settings.recovery_reset_success')"
                      :description="
                        $t('settings.recovery_reset_success_description')
                      "
                      :showCloseButton="false"
                      class="mg-bottom"
                    />
                    <template
                      v-if="
                        recoveryCredentialsLoaded &&
                        recoveryCredentialsAvailable
                      "
                    >
                      <div class="credential-field">
                        <label class="bx--label">
                          {{ $t("settings.recovery_username") }}
                        </label>
                        <NsCodeSnippet
                          light
                          hideExpandButton
                          :copyTooltip="$t('settings.copy_to_clipboard')"
                          :copy-feedback="$t('settings.copied_to_clipboard')"
                          :feedback-aria-label="
                            $t('settings.copied_to_clipboard')
                          "
                          >{{ recoveryUsername }}</NsCodeSnippet
                        >
                      </div>
                      <div class="credential-field">
                        <label class="bx--label">
                          {{ $t("settings.recovery_password") }}
                        </label>
                        <NsCodeSnippet
                          light
                          hideExpandButton
                          :copyTooltip="$t('settings.copy_to_clipboard')"
                          :copy-feedback="$t('settings.copied_to_clipboard')"
                          :feedback-aria-label="
                            $t('settings.copied_to_clipboard')
                          "
                          >{{ recoveryPassword }}</NsCodeSnippet
                        >
                      </div>
                    </template>
                    <NsInlineNotification
                      v-else-if="
                        recoveryCredentialsLoaded &&
                        !recoveryCredentialsAvailable
                      "
                      kind="warning"
                      :title="$t('settings.recovery_unavailable_title')"
                      :description="$t('settings.recovery_unavailable')"
                      :showCloseButton="false"
                      class="mg-bottom"
                    />
                    <NsButton
                      type="button"
                      kind="secondary"
                      :icon="Password20"
                      :disabled="
                        loading.getRecoveryCredentials ||
                        loading.resetRecoveryPassword
                      "
                      @click="showRecoveryResetModal"
                    >
                      {{ $t("settings.recovery_generate_password") }}
                    </NsButton>
                  </template>
                </template>
              </cv-accordion-item>
            </cv-accordion>
            <div v-if="setupMode === 'managed'" class="mail-settings">
              <h3>{{ $t("settings.mail_title") }}</h3>
              <p class="section-description">
                {{ $t("settings.mail_description") }}
              </p>
              <cv-toggle
                value="smarthostMail"
                :label="$t('settings.smarthost_mail')"
                v-model="isSmarthostMailEnabled"
                :disabled="loading.getConfiguration || loading.configureModule"
                class="mg-bottom"
              >
                <template slot="text-left">{{
                  $t("settings.disabled")
                }}</template>
                <template slot="text-right">{{
                  $t("settings.enabled")
                }}</template>
              </cv-toggle>
              <template v-if="isSmarthostMailEnabled">
                <NsInlineNotification
                  v-if="!isSmarthostAvailable"
                  kind="warning"
                  :title="$t('settings.smarthost_unavailable_title')"
                  :description="$t('settings.smarthost_unavailable')"
                  :showCloseButton="false"
                />
                <cv-text-input
                  :label="$t('settings.mailer_from')"
                  :placeholder="`no-reply@${host || 'gitea.example.org'}`"
                  v-model.trim="mailerFrom"
                  class="mg-bottom"
                  :invalid-message="$t(error.mailer_from)"
                  :disabled="
                    loading.getConfiguration || loading.configureModule
                  "
                  ref="mailer_from"
                >
                </cv-text-input>
                <p class="field-help">
                  {{ $t("settings.mailer_from_help") }}
                </p>
              </template>
            </div>
            <p v-else-if="setupMode === 'manual'" class="field-help">
              {{ $t("settings.mail_manual_help") }}
            </p>
            <div v-if="setupMode === 'managed'" class="sso-settings">
              <h3>{{ $t("settings.sso_title") }}</h3>
              <p class="section-description">
                {{ $t("settings.sso_description") }}
              </p>
              <cv-toggle
                value="ssoEnabled"
                :label="$t('settings.sso_enabled')"
                v-model="isSsoEnabled"
                :disabled="loading.getConfiguration || loading.configureModule"
                class="mg-bottom"
              >
                <template slot="text-left">{{
                  $t("settings.disabled")
                }}</template>
                <template slot="text-right">{{
                  $t("settings.enabled")
                }}</template>
              </cv-toggle>
              <template v-if="isSsoEnabled">
                <NsInlineNotification
                  v-if="error.listIdpModules"
                  kind="error"
                  :title="$t('action.list-installed-modules')"
                  :description="error.listIdpModules"
                  :showCloseButton="false"
                  class="mg-bottom"
                />
                <NsComboBox
                  v-model="ssoIdpModule"
                  :options="idpModules"
                  auto-highlight
                  :title="$t('settings.sso_idp_module')"
                  :label="$t('settings.sso_idp_module_placeholder')"
                  :invalid-message="$t(error.sso_idp_module)"
                  :disabled="
                    loading.getConfiguration ||
                    loading.configureModule ||
                    loading.listIdpModules
                  "
                  class="mg-bottom"
                  ref="sso_idp_module"
                >
                </NsComboBox>
                <NsComboBox
                  v-model="ssoDomain"
                  :options="allDomains"
                  auto-highlight
                  :title="$t('settings.sso_domain')"
                  :label="$t('settings.ad_domain_placeholder')"
                  :invalid-message="$t(error.sso_domain)"
                  :disabled="
                    loading.getConfiguration ||
                    loading.configureModule ||
                    loading.listUserDomains
                  "
                  class="mg-bottom"
                  ref="sso_domain"
                >
                </NsComboBox>
                <cv-text-input
                  :label="$t('settings.sso_admin_group')"
                  placeholder="gitea-admin"
                  v-model.trim="ssoAdminGroup"
                  class="mg-bottom"
                  :disabled="
                    loading.getConfiguration || loading.configureModule
                  "
                >
                </cv-text-input>
                <p class="field-help">
                  {{ $t("settings.sso_admin_group_help") }}
                </p>
                <p class="field-help">{{ $t("settings.sso_group_help") }}</p>
              </template>
              <cv-toggle
                value="ssoAutoRegistration"
                :label="$t('settings.sso_auto_registration')"
                v-model="isSsoAutoRegistrationEnabled"
                :disabled="loading.getConfiguration || loading.configureModule"
                class="mg-bottom"
              >
                <template slot="text-left">{{
                  $t("settings.disabled")
                }}</template>
                <template slot="text-right">{{
                  $t("settings.enabled")
                }}</template>
              </cv-toggle>
            </div>
            <section class="central-auth-settings">
              <h3>{{ $t("central_mfa.title") }}</h3>
              <cv-select
                :label="$t('central_mfa.policy')"
                v-model="centralAuth"
                :disabled="
                  loading.getConfiguration ||
                  loading.configureModule ||
                  !!error.getConfiguration
                "
              >
                <cv-select-option value="legacy">{{
                  $t("central_mfa.legacy")
                }}</cv-select-option>
                <cv-select-option
                  value="idp_mfa"
                  :disabled="centralAuthConflict"
                  >{{ $t("central_mfa.idp_mfa") }}</cv-select-option
                >
              </cv-select>
              <p>
                {{ $t("central_mfa.state") }}:
                {{ $t("central_mfa." + centralAuthReadiness) }}
              </p>
              <p v-if="centralAuthConflict">{{ $t("central_mfa.conflict") }}</p>
              <ul>
                <li v-for="(issue, index) in centralAuthIssues" :key="index">
                  {{ centralIssueText(issue) }}
                </li>
              </ul>
              <p>{{ $t("central_mfa.scope") }}</p>
              <p>{{ $t("central_mfa.recovery") }}</p>
              <p
                v-if="
                  centralAuth === 'idp_mfa' ||
                  configuredCentralAuth === 'idp_mfa'
                "
                role="alert"
              >
                {{ $t("central_mfa.password_disabled") }}
              </p>
              <p>{{ $t("central_mfa.factors") }}</p>
            </section>
            <!-- advanced options -->
            <cv-accordion class="maxwidth mg-bottom">
              <cv-accordion-item>
                <template slot="title">{{ $t("settings.advanced") }}</template>
                <template slot="content">
                  <p class="ssh-port">
                    <strong>{{ $t("settings.ssh_port") }}:</strong>
                    {{ sshPort || "-" }}
                  </p>
                  <p>{{ $t("settings.ssh_port_help") }}</p>
                </template>
              </cv-accordion-item>
            </cv-accordion>
            <cv-row v-if="error.configureModule">
              <cv-column>
                <NsInlineNotification
                  kind="error"
                  :title="$t('action.configure-module')"
                  :description="error.configureModule"
                  :showCloseButton="false"
                />
              </cv-column>
            </cv-row>
            <NsButton
              kind="primary"
              :icon="Save20"
              :loading="loading.configureModule"
              :disabled="loading.getConfiguration || loading.configureModule"
              >{{ $t("settings.save") }}</NsButton
            >
          </cv-form>
        </cv-tile>
      </cv-column>
    </cv-row>
    <!-- Same typed-confirmation pattern as NsDangerDeleteModal; not recovery reset. -->
    <NsModal
      kind="danger"
      size="default"
      :visible="!!centralCutoverPending"
      :primary-button-disabled="centralCutoverInput !== 'idp_mfa'"
      @modal-hidden="closeCentralCutover"
      @secondary-click="closeCentralCutover"
      @primary-click="confirmCentralCutover"
    >
      <template slot="title">{{ $t("central_mfa.confirm_title") }}</template>
      <template slot="content">
        <p>{{ $t("central_mfa.confirm_password") }}</p>
        <p>{{ $t("central_mfa.confirm_sessions") }}</p>
        <p>{{ $t("central_mfa.confirm_recovery") }}</p>
        <p>{{ $t("central_mfa.factors") }}</p>
        <cv-text-input
          :label="$t('central_mfa.confirm_type')"
          v-model="centralCutoverInput"
        />
      </template>
      <template slot="secondary-button">{{ $t("settings.cancel") }}</template>
      <template slot="primary-button">{{
        $t("central_mfa.confirm_button")
      }}</template>
    </NsModal>
    <NsModal
      kind="danger"
      size="default"
      :visible="isRecoveryResetModalShown"
      :isLoading="loading.resetRecoveryPassword"
      :primary-button-disabled="loading.resetRecoveryPassword"
      :autoHideOff="loading.resetRecoveryPassword"
      @modal-hidden="closeRecoveryResetModal"
      @secondary-click="closeRecoveryResetModal"
      @primary-click="resetRecoveryPassword"
    >
      <template slot="title">
        {{ $t("settings.recovery_confirm_title") }}
      </template>
      <template slot="content">
        <NsInlineNotification
          kind="warning"
          :title="$t('settings.recovery_confirm_warning_title')"
          :description="$t('settings.recovery_confirm_warning')"
          :showCloseButton="false"
          class="mg-bottom"
        />
        <p>{{ $t("settings.recovery_confirm_description") }}</p>
        <NsInlineNotification
          v-if="error.resetRecoveryPassword"
          kind="error"
          :title="$t('action.reset-recovery-password')"
          :description="error.resetRecoveryPassword"
          :showCloseButton="false"
          class="mg-top"
        />
      </template>
      <template slot="secondary-button">
        {{ $t("settings.cancel") }}
      </template>
      <template slot="primary-button">
        {{ $t("settings.recovery_confirm_button") }}
      </template>
    </NsModal>
  </cv-grid>
</template>

<script>
import to from "await-to-js";
import { mapState } from "vuex";
import {
  QueryParamService,
  UtilService,
  TaskService,
  IconService,
  PageTitleService,
} from "@nethserver/ns8-ui-lib";

export default {
  name: "Settings",
  mixins: [
    TaskService,
    IconService,
    UtilService,
    QueryParamService,
    PageTitleService,
  ],
  pageTitle() {
    return this.$t("settings.title") + " - " + this.appName;
  },
  data() {
    return {
      q: {
        page: "settings",
      },
      urlCheckInterval: null,
      host: "",
      mailerFrom: "",
      isSmarthostMailEnabled: false,
      isSsoAutoRegistrationEnabled: false,
      isSsoEnabled: false,
      centralAuth: "legacy",
      configuredCentralAuth: "legacy",
      centralCutoverPending: false,
      centralCutoverInput: "",
      centralCutoverApproved: "",
      centralCutoverRequestedSnapshot: "",
      centralAuthStatus: null,
      centralAuthSnapshot: "",
      ssoIdpModule: "",
      ssoDomain: "",
      ssoAdminGroup: "",
      idpModules: [],
      allDomains: [],
      isSmarthostAvailable: false,
      sshPort: 0,
      setupMode: "",
      setupModeState: "pending",
      isLetsEncryptEnabled: false,
      isHttpToHttpsEnabled: true,
      isAdEnabled: false,
      adDomain: "",
      adDomains: [],
      adUserGroup: "gitea-user",
      adAdminGroup: "gitea-admin",
      adUserSearchBase: "",
      adNestedGroups: false,
      recoveryUsername: "ns8-recovery-admin",
      recoveryPassword: "",
      recoveryCredentialsAvailable: false,
      recoveryCredentialsLoaded: false,
      recoveryPasswordRotated: false,
      isRecoverySectionOpen: false,
      showRecoverySuccessAfterLoad: false,
      isRecoveryResetModalShown: false,
      loading: {
        getConfiguration: false,
        configureModule: false,
        listUserDomains: false,
        listIdpModules: false,
        getRecoveryCredentials: false,
        resetRecoveryPassword: false,
      },
      error: {
        getConfiguration: "",
        configureModule: "",
        host: "",
        mailer_from: "",
        setup_mode: "",
        lets_encrypt: "",
        http2https: "",
        listUserDomains: "",
        listIdpModules: "",
        ad_domain: "",
        ad_user_group: "",
        ad_admin_group: "",
        ad_user_search_base: "",
        getRecoveryCredentials: "",
        resetRecoveryPassword: "",
      },
    };
  },
  computed: {
    ...mapState(["instanceName", "core", "appName"]),
    centralCutoverSnapshot() {
      // Cover every submitted value and the persisted migration baseline.
      return JSON.stringify([
        this.configuredCentralAuth,
        this.setupModeState,
        this.centralAuth,
        this.host,
        this.isLetsEncryptEnabled,
        this.isHttpToHttpsEnabled,
        this.setupMode,
        this.mailerFrom,
        this.isSmarthostMailEnabled,
        this.isSsoEnabled,
        this.ssoIdpModule,
        this.ssoDomain,
        this.ssoAdminGroup,
        this.isSsoAutoRegistrationEnabled,
        this.isAdEnabled,
        this.adDomain,
        this.adUserGroup,
        this.adAdminGroup,
        this.adUserSearchBase,
        this.adNestedGroups,
      ]);
    },
    centralAuthConflict() {
      return (
        this.setupMode !== "managed" || !this.isSsoEnabled || this.isAdEnabled
      );
    },
    centralAuthCurrentSnapshot() {
      return JSON.stringify([
        this.centralAuth,
        this.setupMode,
        this.isSsoEnabled,
        this.isAdEnabled,
        this.ssoIdpModule,
        this.ssoDomain,
      ]);
    },
    centralAuthReadiness() {
      if (
        this.loading.getConfiguration ||
        this.loading.configureModule ||
        this.error.getConfiguration ||
        this.error.configureModule ||
        !this.centralAuthStatus ||
        this.centralAuthCurrentSnapshot !== this.centralAuthSnapshot
      )
        return "unknown";
      if (this.centralAuth === "legacy")
        return this.centralAuthStatus.state === "legacy" ? "legacy" : "unknown";
      if (
        this.centralAuthConflict ||
        this.centralAuthStatus.state === "blocked" ||
        this.centralAuthStatus.issues.length
      )
        return "blocked";
      return this.centralAuthStatus.state === "ready" ? "ready" : "unknown";
    },
    centralAuthIssues() {
      return this.centralAuthStatus ? this.centralAuthStatus.issues : [];
    },
  },
  watch: {
    centralCutoverSnapshot: {
      // Immediate invalidation also catches edit-and-revert in one render tick.
      sync: true,
      handler() {
        this.closeCentralCutover();
      },
    },
    centralAuthCurrentSnapshot(current) {
      if (current === this.centralAuthSnapshot) return;
      this.centralAuthStatus = null;
      this.centralAuthSnapshot = "";
      this.settingsTaskListeners = this.settingsTaskListeners.filter(
        (entry) => {
          if (
            ["get-configuration", "configure-module"].includes(entry.action)
          ) {
            this.core.$root.$off(entry.name, entry.callback);
            return false;
          }
          return true;
        }
      );
      this.loading.getConfiguration = false;
      this.loading.configureModule = false;
      this.clearRecoveryCredentials();
    },
  },
  created() {
    this.settingsTasksActive = true;
    this.settingsTaskListeners = [];
    this.getConfiguration();
  },
  beforeRouteEnter(to, from, next) {
    next((vm) => {
      vm.watchQueryData(vm);
      vm.urlCheckInterval = vm.initUrlBindingForApp(vm, vm.q.page);
    });
  },
  beforeRouteLeave(to, from, next) {
    this.disposeSettingsTasks();
    clearInterval(this.urlCheckInterval);
    this.clearRecoveryCredentials();
    next();
  },
  beforeDestroy() {
    this.disposeSettingsTasks();
    this.clearRecoveryCredentials();
  },
  methods: {
    centralIssueText(issue) {
      const known = [
        "idp_mfa_not_ready",
        "idp_unavailable",
        "sso_disabled",
        "ad_enabled",
        "unlinked_accounts",
        "unsupported_session_provider",
        "local_2fa_required",
      ];
      return this.$t(
        known.includes(issue)
          ? "central_mfa.issue_" + issue
          : "central_mfa.issue_unknown"
      );
    },
    disposeSettingsTasks() {
      this.closeCentralCutover();
      this.settingsTasksActive = false;
      this.centralAuthStatus = null;
      for (const entry of this.settingsTaskListeners)
        this.core.$root.$off(entry.name, entry.callback);
      this.settingsTaskListeners = [];
    },
    registerSettingsTask(name, handler) {
      const match = name.match(
        /^(.*)-(?:aborted|completed|validation-failed)-(.+)$/
      );
      const action = match[1];
      const eventId = match[2];
      // Superseded requests cannot update this view, even before navigation.
      this.settingsTaskListeners = this.settingsTaskListeners.filter(
        (entry) => {
          if (entry.action === action && entry.eventId !== eventId) {
            this.core.$root.$off(entry.name, entry.callback);
            return false;
          }
          return true;
        }
      );
      const requestSnapshot = this.centralAuthCurrentSnapshot;
      const callback = (...args) => {
        if (
          !this.settingsTasksActive ||
          (["get-configuration", "configure-module"].includes(action) &&
            requestSnapshot !== this.centralAuthCurrentSnapshot)
        )
          return;
        this.settingsTaskListeners = this.settingsTaskListeners.filter(
          (entry) => {
            if (entry.action === action && entry.eventId === eventId) {
              this.core.$root.$off(entry.name, entry.callback);
              return false;
            }
            return true;
          }
        );
        handler(...args);
      };
      this.settingsTaskListeners.push({ name, callback, action, eventId });
      this.core.$root.$on(name, callback);
    },
    async getConfiguration() {
      this.closeCentralCutover();
      this.centralAuthStatus = null;
      this.loading.getConfiguration = true;
      this.error.getConfiguration = "";
      const taskAction = "get-configuration";
      const eventId = this.getUuid();

      // register to task error
      this.registerSettingsTask(
        `${taskAction}-aborted-${eventId}`,
        this.getConfigurationAborted
      );

      // register to task completion
      this.registerSettingsTask(
        `${taskAction}-completed-${eventId}`,
        this.getConfigurationCompleted
      );

      const res = await to(
        this.createModuleTaskForApp(this.instanceName, {
          action: taskAction,
          extra: {
            title: this.$t("action." + taskAction),
            isNotificationHidden: true,
            eventId,
          },
        })
      );
      const err = res[0];

      if (!this.settingsTasksActive) return;
      if (err) {
        this.error.getConfiguration = this.$t("error.generic_error");
        this.loading.getConfiguration = false;
        return;
      }
    },
    getConfigurationAborted() {
      this.error.getConfiguration = this.$t("error.generic_error");
      this.loading.getConfiguration = false;
    },
    getConfigurationCompleted(taskContext, taskResult) {
      this.closeCentralCutover();
      const config = taskResult.output;
      this.centralAuth =
        config.central_auth === undefined ? "legacy" : config.central_auth;
      this.configuredCentralAuth = this.centralAuth;
      const status = config.central_auth_status;
      this.centralAuthStatus =
        status &&
        ["legacy", "blocked", "ready"].includes(status.state) &&
        Array.isArray(status.issues)
          ? { state: status.state, issues: status.issues }
          : null;
      this.host = config.host;
      this.mailerFrom = config.mailer_from;
      this.isSmarthostMailEnabled = config.smarthost_mail;
      this.isSsoAutoRegistrationEnabled = config.sso_auto_registration;
      this.isSsoEnabled = config.sso_enabled;
      this.ssoIdpModule = config.sso_idp_module;
      this.ssoDomain = config.sso_domain;
      this.ssoAdminGroup = config.sso_admin_group;
      this.isSmarthostAvailable = config.smarthost_available;
      this.sshPort = config.ssh_port;
      this.setupModeState = config.setup_mode;
      this.setupMode = config.setup_mode === "pending" ? "" : config.setup_mode;
      this.isLetsEncryptEnabled = config.lets_encrypt;
      this.isHttpToHttpsEnabled = config.http2https;
      this.isAdEnabled = config.ad_enabled;
      this.adDomain = config.ad_domain;
      this.adUserGroup = config.ad_user_group;
      this.adAdminGroup = config.ad_admin_group;
      this.adUserSearchBase = config.ad_user_search_base;
      this.adNestedGroups = config.ad_nested_groups;
      this.centralAuthSnapshot = this.centralAuthCurrentSnapshot;

      this.loading.getConfiguration = false;
      if (config.setup_mode !== "manual" && !this.adDomains.length) {
        this.listUserDomains();
        this.listIdpModules();
      }
      this.focusElement("host");
    },
    validateConfigureModule() {
      this.clearErrors(this);

      let isValidationOk = true;
      if (
        !["legacy", "idp_mfa"].includes(this.centralAuth) ||
        (this.centralAuth === "idp_mfa" && this.centralAuthConflict)
      ) {
        this.error.configureModule = this.$t("central_mfa.conflict");
        isValidationOk = false;
      }
      if (!this.host) {
        this.error.host = "common.required";

        if (isValidationOk) {
          this.focusElement("host");
        }
        isValidationOk = false;
      }
      if (!this.setupMode) {
        this.error.setup_mode = "common.required";
        if (isValidationOk) {
          this.focusElement("setup_mode");
        }
        isValidationOk = false;
      }
      if (
        this.setupMode === "managed" &&
        this.isSmarthostMailEnabled &&
        this.mailerFrom &&
        (this.mailerFrom.length > 254 ||
          !/^[A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/.test(
            this.mailerFrom
          ))
      ) {
        this.error.mailer_from = "settings.invalid_mailer_from";
        if (isValidationOk) {
          this.focusElement("mailer_from");
        }
        isValidationOk = false;
      }
      const validateSso = this.setupMode === "managed" && this.isSsoEnabled;
      if (validateSso && !this.ssoIdpModule) {
        this.error.sso_idp_module = "common.required";
        if (isValidationOk) {
          this.focusElement("sso_idp_module");
        }
        isValidationOk = false;
      }
      if (validateSso && !this.ssoDomain) {
        this.error.sso_domain = "common.required";
        if (isValidationOk) {
          this.focusElement("sso_domain");
        }
        isValidationOk = false;
      }
      const validateAd = this.setupMode === "managed" && this.isAdEnabled;
      if (validateAd && !this.adDomain) {
        this.error.ad_domain = "common.required";
        if (isValidationOk) {
          this.focusElement("ad_domain");
        }
        isValidationOk = false;
      }
      if (validateAd && !this.adUserGroup) {
        this.error.ad_user_group = "common.required";
        if (isValidationOk) {
          this.focusElement("ad_user_group");
        }
        isValidationOk = false;
      }
      if (validateAd && !this.adAdminGroup) {
        this.error.ad_admin_group = "common.required";
        if (isValidationOk) {
          this.focusElement("ad_admin_group");
        }
        isValidationOk = false;
      }
      if (
        validateAd &&
        this.adUserGroup &&
        this.adAdminGroup &&
        this.adUserGroup.toLocaleLowerCase() ===
          this.adAdminGroup.toLocaleLowerCase()
      ) {
        this.error.ad_admin_group = "settings.ad_groups_must_differ";
        if (isValidationOk) {
          this.focusElement("ad_admin_group");
        }
        isValidationOk = false;
      }
      return isValidationOk;
    },
    configureModuleValidationFailed(validationErrors) {
      this.loading.configureModule = false;
      let focusAlreadySet = false;

      for (const validationError of validationErrors) {
        const param = validationError.parameter;
        // set i18n error message
        if (Object.prototype.hasOwnProperty.call(this.error, param))
          this.error[param] = this.$t("error.generic_error");
        this.error.configureModule = this.$t("error.generic_error");

        if (!focusAlreadySet) {
          this.focusElement(param);
          focusAlreadySet = true;
        }
      }
    },
    closeCentralCutover() {
      this.centralCutoverPending = false;
      this.centralCutoverInput = "";
      this.centralCutoverApproved = "";
      this.centralCutoverRequestedSnapshot = "";
    },
    confirmCentralCutover() {
      if (
        !this.settingsTasksActive ||
        !this.centralCutoverPending ||
        this.centralCutoverInput !== "idp_mfa" ||
        this.centralCutoverRequestedSnapshot !== this.centralCutoverSnapshot
      ) {
        this.closeCentralCutover();
        return;
      }
      const approved = this.centralCutoverRequestedSnapshot;
      this.closeCentralCutover();
      this.centralCutoverApproved = approved;
      this.configureModule();
    },
    async configureModule() {
      if (
        !this.settingsTasksActive ||
        this.loading.getConfiguration ||
        this.loading.configureModule ||
        this.error.getConfiguration
      ) {
        this.closeCentralCutover();
        return;
      }
      const isValidationOk = this.validateConfigureModule();
      if (!isValidationOk) {
        this.closeCentralCutover();
        return;
      }

      if (
        this.centralAuth === "idp_mfa" &&
        this.configuredCentralAuth !== "idp_mfa" &&
        this.centralCutoverApproved !== this.centralCutoverSnapshot
      ) {
        this.centralCutoverRequestedSnapshot = this.centralCutoverSnapshot;
        this.centralCutoverPending = true;
        this.centralCutoverInput = "";
        return;
      }
      this.closeCentralCutover();
      this.centralAuthStatus = null;
      this.loading.configureModule = true;
      const taskAction = "configure-module";
      const eventId = this.getUuid();

      // register to task error
      this.registerSettingsTask(
        `${taskAction}-aborted-${eventId}`,
        this.configureModuleAborted
      );

      // register to task validation
      this.registerSettingsTask(
        `${taskAction}-validation-failed-${eventId}`,
        this.configureModuleValidationFailed
      );

      // register to task completion
      this.registerSettingsTask(
        `${taskAction}-completed-${eventId}`,
        this.configureModuleCompleted
      );
      const res = await to(
        this.createModuleTaskForApp(this.instanceName, {
          action: taskAction,
          data: {
            central_auth: this.centralAuth,
            host: this.host,
            lets_encrypt: this.isLetsEncryptEnabled,
            http2https: this.isHttpToHttpsEnabled,
            setup_mode: this.setupMode,
            mailer_from: this.mailerFrom,
            smarthost_mail:
              this.setupMode === "managed" && this.isSmarthostMailEnabled,
            sso_enabled: this.setupMode === "managed" && this.isSsoEnabled,
            sso_idp_module: this.ssoIdpModule,
            sso_domain: this.ssoDomain,
            sso_admin_group: this.ssoAdminGroup,
            sso_auto_registration:
              this.setupMode === "managed" && this.isSsoAutoRegistrationEnabled,
            ad_enabled: this.setupMode === "managed" && this.isAdEnabled,
            ad_domain: this.adDomain,
            ad_user_group: this.adUserGroup,
            ad_admin_group: this.adAdminGroup,
            ad_user_search_base: this.adUserSearchBase,
            ad_nested_groups: this.adNestedGroups,
          },
          extra: {
            title: this.$t("settings.instance_configuration", {
              instance: this.instanceName,
            }),
            description: this.$t("settings.configuring"),
            eventId,
          },
        })
      );
      const err = res[0];

      if (!this.settingsTasksActive) return;
      if (err) {
        this.error.configureModule = this.$t("error.generic_error");
        this.loading.configureModule = false;
        return;
      }
    },
    configureModuleAborted() {
      this.error.configureModule = this.$t("error.generic_error");
      this.loading.configureModule = false;
    },
    configureModuleCompleted() {
      this.loading.configureModule = false;

      // reload configuration
      this.getConfiguration();
    },
    async listUserDomains() {
      this.loading.listUserDomains = true;
      this.error.listUserDomains = "";
      const taskAction = "list-user-domains";
      const eventId = this.getUuid();

      this.registerSettingsTask(
        `${taskAction}-aborted-${eventId}`,
        this.listUserDomainsAborted
      );
      this.registerSettingsTask(
        `${taskAction}-completed-${eventId}`,
        this.listUserDomainsCompleted
      );

      const res = await to(
        this.createClusterTaskForApp({
          action: taskAction,
          extra: {
            title: this.$t("action." + taskAction),
            isNotificationHidden: true,
            eventId,
          },
        })
      );
      const err = res[0];
      if (!this.settingsTasksActive) return;
      if (err) {
        this.error.listUserDomains = this.$t("error.generic_error");
        this.loading.listUserDomains = false;
      }
    },
    listUserDomainsAborted() {
      this.error.listUserDomains = this.$t("error.generic_error");
      this.loading.listUserDomains = false;
    },
    async listIdpModules() {
      this.loading.listIdpModules = true;
      this.error.listIdpModules = "";
      const taskAction = "list-installed-modules";
      const eventId = this.getUuid();

      this.registerSettingsTask(
        `${taskAction}-aborted-${eventId}`,
        this.listIdpModulesAborted
      );
      this.registerSettingsTask(
        `${taskAction}-completed-${eventId}`,
        this.listIdpModulesCompleted
      );

      const res = await to(
        this.createClusterTaskForApp({
          action: taskAction,
          extra: {
            title: this.$t("action." + taskAction),
            isNotificationHidden: true,
            eventId,
          },
        })
      );
      const err = res[0];
      if (!this.settingsTasksActive) return;
      if (err) {
        this.error.listIdpModules = this.$t("error.generic_error");
        this.loading.listIdpModules = false;
      }
    },
    listIdpModulesAborted() {
      this.error.listIdpModules = this.$t("error.generic_error");
      this.loading.listIdpModules = false;
    },
    listIdpModulesCompleted(taskContext, taskResult) {
      const output = taskResult.output || {};
      // The image name is the registry path without the tag.
      this.idpModules = Object.keys(output)
        .filter((image) => /(^|\/)idp-reworked$/.test(image))
        .flatMap((image) => output[image])
        .map((module) => ({
          name: module.id,
          label: module.ui_name
            ? `${module.ui_name} (${module.id})`
            : module.id,
          value: module.id,
        }));
      this.loading.listIdpModules = false;
    },
    listUserDomainsCompleted(taskContext, taskResult) {
      this.allDomains = taskResult.output.domains.map((domain) => ({
        name: domain.name,
        label: domain.name,
        value: domain.name,
      }));
      this.adDomains = taskResult.output.domains
        .filter((domain) => domain.schema === "ad")
        .map((domain) => ({
          name: domain.name,
          label: domain.name,
          value: domain.name,
        }));
      this.loading.listUserDomains = false;
    },
    recoveryAccordionChanged({ changedIndex, state }) {
      if (changedIndex !== 0) {
        return;
      }
      if (state[0]) {
        this.isRecoverySectionOpen = true;
        this.getRecoveryCredentials();
      } else {
        this.clearRecoveryCredentials();
      }
    },
    clearRecoveryCredentials() {
      this.recoveryPassword = "";
      this.recoveryCredentialsAvailable = false;
      this.recoveryCredentialsLoaded = false;
      this.recoveryPasswordRotated = false;
      this.isRecoverySectionOpen = false;
      this.showRecoverySuccessAfterLoad = false;
      this.error.getRecoveryCredentials = "";
    },
    async getRecoveryCredentials(showSuccess = false) {
      if (this.loading.getRecoveryCredentials) {
        return;
      }
      this.loading.getRecoveryCredentials = true;
      this.error.getRecoveryCredentials = "";
      this.recoveryPassword = "";
      this.recoveryCredentialsAvailable = false;
      this.recoveryCredentialsLoaded = false;
      this.recoveryPasswordRotated = false;
      this.showRecoverySuccessAfterLoad = showSuccess;
      const taskAction = "get-recovery-credentials";
      const eventId = this.getUuid();

      this.registerSettingsTask(
        `${taskAction}-aborted-${eventId}`,
        this.getRecoveryCredentialsAborted
      );
      this.registerSettingsTask(
        `${taskAction}-completed-${eventId}`,
        this.getRecoveryCredentialsCompleted
      );

      const res = await to(
        this.createModuleTaskForApp(this.instanceName, {
          action: taskAction,
          data: {},
          extra: {
            title: this.$t("action." + taskAction),
            isNotificationHidden: true,
            eventId,
          },
        })
      );
      const err = res[0];
      if (!this.settingsTasksActive) return;
      if (err) {
        this.error.getRecoveryCredentials = this.$t("error.generic_error");
        this.loading.getRecoveryCredentials = false;
      }
    },
    getRecoveryCredentialsAborted() {
      this.error.getRecoveryCredentials = this.$t("error.generic_error");
      this.loading.getRecoveryCredentials = false;
    },
    getRecoveryCredentialsCompleted(taskContext, taskResult) {
      this.loading.getRecoveryCredentials = false;
      if (!this.isRecoverySectionOpen) {
        this.showRecoverySuccessAfterLoad = false;
        return;
      }
      const credentials = taskResult.output;
      this.recoveryUsername = credentials.username;
      this.recoveryPassword = credentials.password;
      this.recoveryCredentialsAvailable = credentials.available;
      this.recoveryCredentialsLoaded = true;
      this.recoveryPasswordRotated = this.showRecoverySuccessAfterLoad;
      this.showRecoverySuccessAfterLoad = false;
    },
    showRecoveryResetModal() {
      this.error.resetRecoveryPassword = "";
      this.isRecoveryResetModalShown = true;
    },
    closeRecoveryResetModal() {
      if (this.loading.resetRecoveryPassword) {
        return;
      }
      this.isRecoveryResetModalShown = false;
      this.error.resetRecoveryPassword = "";
    },
    async resetRecoveryPassword() {
      if (this.loading.resetRecoveryPassword) {
        return;
      }
      this.loading.resetRecoveryPassword = true;
      this.error.resetRecoveryPassword = "";
      const taskAction = "reset-recovery-password";
      const eventId = this.getUuid();

      this.registerSettingsTask(
        `${taskAction}-aborted-${eventId}`,
        this.resetRecoveryPasswordAborted
      );
      this.registerSettingsTask(
        `${taskAction}-completed-${eventId}`,
        this.resetRecoveryPasswordCompleted
      );

      const res = await to(
        this.createModuleTaskForApp(this.instanceName, {
          action: taskAction,
          data: {},
          extra: {
            title: this.$t("action." + taskAction),
            isNotificationHidden: true,
            eventId,
          },
        })
      );
      const err = res[0];
      if (!this.settingsTasksActive) return;
      if (err) {
        this.error.resetRecoveryPassword = this.$t("error.generic_error");
        this.loading.resetRecoveryPassword = false;
      }
    },
    resetRecoveryPasswordAborted() {
      this.error.resetRecoveryPassword = this.$t("error.generic_error");
      this.loading.resetRecoveryPassword = false;
    },
    resetRecoveryPasswordCompleted() {
      this.loading.resetRecoveryPassword = false;
      this.isRecoveryResetModalShown = false;
      this.getRecoveryCredentials(true);
    },
  },
};
</script>

<style scoped lang="scss">
@import "../styles/carbon-utils";
.mg-bottom {
  margin-bottom: $spacing-06;
}

.maxwidth {
  max-width: 38rem;
}

.ssh-port {
  margin-bottom: $spacing-03;
}

.central-auth-settings,
.setup-settings,
.ad-settings,
.mail-settings,
.recovery-settings {
  max-width: 38rem;
  margin: $spacing-07 0;
  padding-top: $spacing-05;
  border-top: 1px solid $ui-03;
}

.setup-help {
  max-width: 38rem;
  margin: -$spacing-02 0 $spacing-05 $spacing-07;
  color: $text-02;
}

.setup-help-locked {
  margin: $spacing-02 0 $spacing-06;
}

.setup-locked {
  margin-top: 0;
}

.setup-error {
  margin-top: -$spacing-03;
  color: $support-01;
  font-size: 0.75rem;
}

.section-description {
  margin: $spacing-03 0 $spacing-06;
}

.field-help {
  margin: -$spacing-05 0 $spacing-06;
  color: $text-02;
}

.recovery-description {
  margin-top: 0;
}

.credential-field {
  margin-bottom: $spacing-06;
}

.mg-top {
  margin-top: $spacing-06;
}
</style>
