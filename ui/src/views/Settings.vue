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
              <h3>{{ $t("settings.mode_title") }}</h3>
              <p class="section-description">
                {{ $t("settings.mode_description") }}
              </p>
              <template v-if="modeState === 'pending'">
                <label class="bx--label">
                  {{ $t("settings.mode_choice") }}
                </label>
                <cv-radio-group vertical>
                  <template v-for="m in modes">
                    <cv-radio-button
                      :key="m"
                      v-model="mode"
                      :value="m"
                      :label="$t(`settings.mode_${m}`)"
                      :disabled="
                        loading.getConfiguration || loading.configureModule
                      "
                      :ref="m === 'sso' ? 'mode' : undefined"
                    ></cv-radio-button>
                    <p :key="m + '-help'" class="setup-help">
                      {{ $t(`settings.mode_${m}_help`) }}
                    </p>
                  </template>
                </cv-radio-group>
                <p v-if="error.mode" class="setup-error">
                  {{ $t(error.mode) }}
                </p>
              </template>
              <template v-else>
                <p>
                  <strong>{{ $t(`settings.mode_${mode}`) }}</strong>
                </p>
                <p class="setup-help setup-help-locked">
                  {{ $t(`settings.mode_${mode}_help`) }}
                </p>
                <p class="field-help setup-locked">
                  {{ $t("settings.mode_locked") }}
                </p>
              </template>
              <NsInlineNotification
                v-if="mode === 'manual'"
                kind="warning"
                :title="$t('settings.mode_manual_warning_title')"
                :description="$t('settings.mode_manual_warning')"
                :showCloseButton="false"
              />
            </div>
            <div
              v-if="mode === 'sso' || mode === 'ad'"
              class="directory-settings"
            >
              <h3>
                {{
                  $t(
                    mode === "sso" ? "settings.sso_title" : "settings.ad_title"
                  )
                }}
              </h3>
              <p class="section-description">
                {{
                  $t(
                    mode === "sso"
                      ? "settings.sso_description"
                      : "settings.ad_description"
                  )
                }}
              </p>
              <NsInlineNotification
                v-if="error.listUserDomains"
                kind="error"
                :title="$t('action.list-user-domains')"
                :description="error.listUserDomains"
                :showCloseButton="false"
                class="mg-bottom"
              />
              <NsComboBox
                v-model="domain"
                :options="mode === 'ad' ? adDomains : allDomains"
                auto-highlight
                :title="$t('settings.domain')"
                :label="$t('settings.domain_placeholder')"
                :invalid-message="$t(error.domain)"
                :disabled="
                  loading.getConfiguration ||
                  loading.configureModule ||
                  loading.listUserDomains ||
                  modeState !== 'pending'
                "
                class="mg-bottom"
                ref="domain"
              >
              </NsComboBox>
              <p class="field-help">{{ $t("settings.domain_locked_help") }}</p>
              <template v-if="mode === 'ad'">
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
              <template v-else>
                <p v-if="modeState === 'sso'" class="field-help">
                  {{
                    idpModule
                      ? $t("settings.sso_idp_found", { module: idpModule })
                      : $t("settings.sso_idp_missing")
                  }}
                </p>
                <cv-text-input
                  :label="$t('settings.sso_access_group')"
                  placeholder="services_gitea"
                  v-model.trim="ssoAccessGroup"
                  class="mg-bottom"
                  :invalid-message="$t(error.sso_access_group)"
                  :disabled="
                    loading.getConfiguration ||
                    loading.configureModule ||
                    modeState !== 'pending'
                  "
                  ref="sso_access_group"
                >
                </cv-text-input>
                <p class="field-help">
                  {{ $t("settings.sso_access_group_help") }}
                </p>
                <NsInlineNotification
                  v-if="modeState === 'sso' && ssoAccess.state !== 'ok'"
                  :kind="ssoAccess.state === 'unknown' ? 'info' : 'warning'"
                  :title="
                    $t('settings.sso_access_' + ssoAccess.state + '_title')
                  "
                  :description="
                    $t('settings.sso_access_' + ssoAccess.state, {
                      group: ssoAccessGroup,
                      client: ssoAccess.client_id,
                    })
                  "
                  :showCloseButton="false"
                  class="mg-bottom"
                />
                <p v-else-if="modeState === 'sso'" class="field-help">
                  {{ $t("settings.sso_access_ok", { group: ssoAccessGroup }) }}
                </p>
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
                <cv-toggle
                  value="ssoAutoRegistration"
                  :label="$t('settings.sso_auto_registration')"
                  v-model="isSsoAutoRegistrationEnabled"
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
              </template>
            </div>
            <cv-accordion
              v-if="modeState !== 'pending' && isManagedMode"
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
            <div v-if="isManagedMode" class="mail-settings">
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
            <p v-else-if="mode === 'manual'" class="field-help">
              {{ $t("settings.mail_manual_help") }}
            </p>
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
      ssoAdminGroup: "",
      ssoAccessGroup: "services_gitea",
      ssoAccess: { state: "none", group: "", client_id: "" },
      idpModule: "",
      allDomains: [],
      isSmarthostAvailable: false,
      sshPort: 0,
      modes: ["sso", "ad", "local", "manual"],
      mode: "",
      modeState: "pending",
      isLetsEncryptEnabled: false,
      isHttpToHttpsEnabled: true,
      domain: "",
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
        getRecoveryCredentials: false,
        resetRecoveryPassword: false,
      },
      error: {
        getConfiguration: "",
        configureModule: "",
        host: "",
        mailer_from: "",
        mode: "",
        lets_encrypt: "",
        http2https: "",
        listUserDomains: "",
        domain: "",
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
    isManagedMode() {
      return ["sso", "ad", "local"].includes(this.mode);
    },
  },
  created() {
    this.getConfiguration();
  },
  beforeRouteEnter(to, from, next) {
    next((vm) => {
      vm.watchQueryData(vm);
      vm.urlCheckInterval = vm.initUrlBindingForApp(vm, vm.q.page);
    });
  },
  beforeRouteLeave(to, from, next) {
    clearInterval(this.urlCheckInterval);
    this.clearRecoveryCredentials();
    next();
  },
  beforeDestroy() {
    this.clearRecoveryCredentials();
  },
  methods: {
    async getConfiguration() {
      this.loading.getConfiguration = true;
      this.error.getConfiguration = "";
      const taskAction = "get-configuration";
      const eventId = this.getUuid();

      // register to task error
      this.core.$root.$once(
        `${taskAction}-aborted-${eventId}`,
        this.getConfigurationAborted
      );

      // register to task completion
      this.core.$root.$once(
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

      if (err) {
        console.error(`error creating task ${taskAction}`, err);
        this.error.getConfiguration = this.getErrorMessage(err);
        this.loading.getConfiguration = false;
        return;
      }
    },
    getConfigurationAborted(taskResult, taskContext) {
      console.error(`${taskContext.action} aborted`, taskResult);
      this.error.getConfiguration = this.$t("error.generic_error");
      this.loading.getConfiguration = false;
    },
    getConfigurationCompleted(taskContext, taskResult) {
      const config = taskResult.output;
      this.host = config.host;
      this.mailerFrom = config.mailer_from;
      this.isSmarthostMailEnabled = config.smarthost_mail;
      this.isSsoAutoRegistrationEnabled = config.sso_auto_registration;
      this.ssoAdminGroup = config.sso_admin_group;
      this.ssoAccessGroup =
        config.sso_access_group ||
        (config.mode === "pending" ? "services_gitea" : "");
      this.ssoAccess = config.sso_access;
      this.idpModule = config.idp_module;
      this.isSmarthostAvailable = config.smarthost_available;
      this.sshPort = config.ssh_port;
      this.modeState = config.mode;
      this.mode = config.mode === "pending" ? "" : config.mode;
      this.isLetsEncryptEnabled = config.lets_encrypt;
      this.isHttpToHttpsEnabled = config.http2https;
      this.domain = config.domain;
      this.adUserGroup = config.ad_user_group;
      this.adAdminGroup = config.ad_admin_group;
      this.adUserSearchBase = config.ad_user_search_base;
      this.adNestedGroups = config.ad_nested_groups;

      this.loading.getConfiguration = false;
      if (
        ["pending", "sso", "ad"].includes(config.mode) &&
        !this.allDomains.length
      ) {
        this.listUserDomains();
      }
      this.focusElement("host");
    },
    validateConfigureModule() {
      this.clearErrors(this);

      let isValidationOk = true;
      if (!this.host) {
        this.error.host = "common.required";

        if (isValidationOk) {
          this.focusElement("host");
        }
        isValidationOk = false;
      }
      if (!this.mode) {
        this.error.mode = "common.required";
        if (isValidationOk) {
          this.focusElement("mode");
        }
        isValidationOk = false;
      }
      if (
        this.isManagedMode &&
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
      const needsDomain = this.mode === "sso" || this.mode === "ad";
      if (needsDomain && !this.domain) {
        this.error.domain = "common.required";
        if (isValidationOk) {
          this.focusElement("domain");
        }
        isValidationOk = false;
      }
      const validateAd = this.mode === "ad";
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
        this.error[param] = this.$t("settings." + validationError.error);

        if (!focusAlreadySet) {
          this.focusElement(param);
          focusAlreadySet = true;
        }
      }
    },
    async configureModule() {
      const isValidationOk = this.validateConfigureModule();
      if (!isValidationOk) {
        return;
      }

      this.loading.configureModule = true;
      const taskAction = "configure-module";
      const eventId = this.getUuid();

      // register to task error
      this.core.$root.$once(
        `${taskAction}-aborted-${eventId}`,
        this.configureModuleAborted
      );

      // register to task validation
      this.core.$root.$once(
        `${taskAction}-validation-failed-${eventId}`,
        this.configureModuleValidationFailed
      );

      // register to task completion
      this.core.$root.$once(
        `${taskAction}-completed-${eventId}`,
        this.configureModuleCompleted
      );
      const res = await to(
        this.createModuleTaskForApp(this.instanceName, {
          action: taskAction,
          data: this.configurePayload(),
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

      if (err) {
        console.error(`error creating task ${taskAction}`, err);
        this.error.configureModule = this.getErrorMessage(err);
        this.loading.configureModule = false;
        return;
      }
    },
    configurePayload() {
      const data = {
        host: this.host,
        lets_encrypt: this.isLetsEncryptEnabled,
        http2https: this.isHttpToHttpsEnabled,
      };
      if (this.modeState === "pending") {
        data.mode = this.mode;
      }
      if (this.isManagedMode) {
        data.smarthost_mail = this.isSmarthostMailEnabled;
        data.mailer_from = this.mailerFrom;
      }
      if (this.mode === "sso" || this.mode === "ad") {
        data.domain = this.domain;
      }
      if (this.mode === "sso") {
        data.sso_admin_group = this.ssoAdminGroup;
        data.sso_access_group = this.ssoAccessGroup;
        data.sso_auto_registration = this.isSsoAutoRegistrationEnabled;
      }
      if (this.mode === "ad") {
        data.ad_user_group = this.adUserGroup;
        data.ad_admin_group = this.adAdminGroup;
        data.ad_user_search_base = this.adUserSearchBase;
        data.ad_nested_groups = this.adNestedGroups;
      }
      return data;
    },
    configureModuleAborted(taskResult, taskContext) {
      console.error(`${taskContext.action} aborted`, taskResult);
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

      this.core.$root.$once(
        `${taskAction}-aborted-${eventId}`,
        this.listUserDomainsAborted
      );
      this.core.$root.$once(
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
      if (err) {
        console.error(`error creating task ${taskAction}`, err);
        this.error.listUserDomains = this.getErrorMessage(err);
        this.loading.listUserDomains = false;
      }
    },
    listUserDomainsAborted(taskResult, taskContext) {
      console.error(`${taskContext.action} aborted`, taskResult);
      this.error.listUserDomains = this.$t("error.generic_error");
      this.loading.listUserDomains = false;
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

      this.core.$root.$once(
        `${taskAction}-aborted-${eventId}`,
        this.getRecoveryCredentialsAborted
      );
      this.core.$root.$once(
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
      if (err) {
        this.error.getRecoveryCredentials = this.getErrorMessage(err);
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

      this.core.$root.$once(
        `${taskAction}-aborted-${eventId}`,
        this.resetRecoveryPasswordAborted
      );
      this.core.$root.$once(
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
      if (err) {
        this.error.resetRecoveryPassword = this.getErrorMessage(err);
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
