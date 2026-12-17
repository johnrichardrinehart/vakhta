package dev.johnrinehart.vakhta

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupWindow
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import dev.johnrinehart.vakhta.core.BuildInfoSnapshot
import dev.johnrinehart.vakhta.core.KeyEncoder
import dev.johnrinehart.vakhta.core.KnockProfile
import dev.johnrinehart.vakhta.core.KnockRequest
import dev.johnrinehart.vakhta.core.TabnetPermissions
import dev.johnrinehart.vakhta.core.TabnetUrls

class MainActivity : Activity(), SessionController.Listener {
    private lateinit var store: ProfileStore
    private lateinit var controller: SessionController
    private val mainHandler = Handler(Looper.getMainLooper())

    // Root containers
    private lateinit var rootContainer: LinearLayout
    private lateinit var topBar: LinearLayout
    private lateinit var connDot: View
    private lateinit var hudTtl: TextView
    private lateinit var partialGrantBanner: TextView

    private lateinit var onboardScroll: ScrollView
    private lateinit var knockCard: LinearLayout
    private lateinit var waitingCard: LinearLayout

    // Onboarding controls
    private lateinit var infoBtn: ImageButton
    private var buildInfoPopup: PopupWindow? = null
    private lateinit var cardTitle: TextView
    private lateinit var serverRow: LinearLayout
    private lateinit var serverUrlInput: EditText
    private lateinit var profileSpinner: Spinner
    private lateinit var profileNameInput: EditText
    private lateinit var deleteProfileBtn: Button
    private lateinit var profileStatus: TextView

    private lateinit var nameWrap: LinearLayout
    private lateinit var nameInput: EditText
    private lateinit var ttlSpinner: Spinner
    private lateinit var reasonInput: EditText
    private lateinit var sessionsInput: EditText
    private lateinit var doorbellWrap: LinearLayout
    private lateinit var doorbellInput: EditText
    private val permCheckboxes = LinkedHashMap<String, CheckBox>()
    private lateinit var primaryActionBtn: Button
    private lateinit var secondaryActionBtn: Button
    private lateinit var escalationBanner: TextView
    private lateinit var errorBanner: TextView
    private var hardwareIdentity: HardwareKeyIdentity? = null
    private var hardwareKeyError: String? = null

    // Waiting controls
    private lateinit var waitingCountdown: TextView
    private lateinit var waitingSas: TextView
    private lateinit var waitingReqDesc: TextView
    private lateinit var waitingApproveCmd: TextView

    // Shell controls
    private lateinit var shellContainer: LinearLayout
    private lateinit var terminalView: TerminalView
    private lateinit var extraKeysBar: ExtraKeysBar

    private var profileNames: List<String> = emptyList()
    private var suppressProfileSelect = false
    private var suppressPermCheck = false
    private var profileFlashRunnable: Runnable? = null
    private var lastPhase: SessionPhase? = null
    private var lastDotColor: Int = 0
    private var vpnConsentInFlight = false
    private var vpnConsentRequestedAtMs = 0L

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = application as VakhtaApp
        store = app.profileStore
        controller = app.controller

        rootContainer =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundColor(getColor(R.color.bg))
            }

        topBar = buildTopBar().also { it.visibility = View.GONE }
        partialGrantBanner =
            TextView(this).apply {
                visibility = View.GONE
                typeface = Typeface.MONOSPACE
                textSize = 12f
                setTextColor(getColor(R.color.warning_text))
                setBackgroundResource(R.drawable.bg_warning)
                setPadding(dp(12f), dp(8f), dp(12f), dp(8f))
            }

        onboardScroll = buildOnboardView()
        shellContainer = buildShellView().also { it.visibility = View.GONE }

        rootContainer.addView(topBar, matchWrap())
        rootContainer.addView(partialGrantBanner, matchWrap())
        rootContainer.addView(
            onboardScroll,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f,
            ),
        )
        rootContainer.addView(
            shellContainer,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f,
            ),
        )

        if (Build.VERSION.SDK_INT >= 30) {
            rootContainer.setOnApplyWindowInsetsListener { v, insets ->
                val bars =
                    insets.getInsets(
                        WindowInsets.Type.systemBars() or
                            WindowInsets.Type.displayCutout() or
                            WindowInsets.Type.ime()
                    )
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                insets
            }
        }

        setContentView(rootContainer)

        restoreSavedProfiles()
        applyLaunchIntent(intent, refreshConfig = false)
        initHardwareIdentityAsync()
        controller.refreshKnockConfig(currentServerUrl())
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        applyLaunchIntent(intent, refreshConfig = true)
    }

    override fun onStart() {
        super.onStart()
        controller.setMicPermissionRequester {
            mainHandler.post {
                if (!isFinishing && !isDestroyed) {
                    requestPermissions(
                        arrayOf(Manifest.permission.RECORD_AUDIO),
                        REQ_MIC_PERMISSION,
                    )
                }
            }
            true
        }
        controller.addListener(this)
    }

    override fun onStop() {
        controller.setMicPermissionRequester(null)
        controller.removeListener(this)
        super.onStop()
    }

    override fun onDestroy() {
        buildInfoPopup?.dismiss()
        buildInfoPopup = null
        profileFlashRunnable?.let { mainHandler.removeCallbacks(it) }
        super.onDestroy()
    }

    private fun applyLaunchIntent(intent: Intent?, refreshConfig: Boolean = true) {
        val data = intent?.data ?: return
        val session = TabnetUrls.extractQueryParam(data.encodedQuery, "session")
        if (!session.isNullOrBlank()) {
            sessionsInput.setText(session)
        }
        val scheme = data.scheme?.lowercase()
        val host = data.host
        if ((scheme == "https" || scheme == "http") && !host.isNullOrBlank()) {
            val port = if (data.port > 0) ":${data.port}" else ""
            val url = "$scheme://$host$port"
            serverUrlInput.setText(url)
            store.setServerUrl(url)
            if (refreshConfig) {
                controller.refreshKnockConfig(url)
            }
        }
    }

    private fun buildTopBar(): LinearLayout {
        val bar =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setBackgroundColor(getColor(R.color.panel))
                setPadding(dp(10f), dp(6f), dp(10f), dp(6f))
                if (Build.VERSION.SDK_INT >= 31) {
                    scrollCaptureHint = View.SCROLL_CAPTURE_HINT_EXCLUDE_DESCENDANTS
                }
            }

        connDot =
            View(this).apply {
                layoutParams =
                    LinearLayout.LayoutParams(dp(10f), dp(10f)).apply { marginEnd = dp(8f) }
                background = makeCircleDrawable(getColor(R.color.yellow))
            }

        hudTtl =
            TextView(this).apply {
                typeface = Typeface.MONOSPACE
                textSize = 12f
                isSingleLine = true
                ellipsize = TextUtils.TruncateAt.END
                setTextColor(getColor(R.color.muted))
            }

        val hudVersion =
            TextView(this).apply {
                text = currentBuildInfo().badgeText()
                typeface = Typeface.MONOSPACE
                textSize = 10f
                isSingleLine = true
                ellipsize = TextUtils.TruncateAt.END
                setTextColor(getColor(R.color.muted))
                setOnClickListener { toggleBuildInfoTooltip(this) }
            }

        val hudStatusCol =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams =
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                        marginEnd = dp(6f)
                    }
                addView(hudTtl)
                addView(hudVersion)
            }

        val kbBtn =
            smallButton(
                getString(R.string.keyboard_btn),
                R.drawable.bg_btn,
                getColor(R.color.text),
            ) {
                terminalView.requestFocusAndKeyboard()
            }
        val permsBtn =
            smallButton(
                getString(R.string.permissions_btn),
                R.drawable.bg_btn,
                getColor(R.color.text),
            ) {
                showPermissionsDialog()
            }
        val disconnectBtn =
            smallButton(
                getString(R.string.disconnect_btn),
                R.drawable.bg_btn_danger,
                getColor(R.color.btn_danger_text),
            ) {
                terminalView.hideKeyboard()
                controller.disconnectSession("Disconnected and wiped ephemeral session state.")
            }

        bar.addView(connDot)
        bar.addView(hudStatusCol)
        bar.addView(kbBtn, wrapWithEndMargin(dp(6f)))
        bar.addView(permsBtn, wrapWithEndMargin(dp(6f)))
        bar.addView(disconnectBtn)
        return bar
    }

    private fun buildOnboardView(): ScrollView {
        val outer =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                isFocusable = true
                isFocusableInTouchMode = true
                setPadding(dp(14f), dp(14f), dp(14f), dp(20f))
            }

        // Brand header with custom vakhta logo
        val header =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(2f), dp(2f), dp(2f), dp(12f))
            }
        val logo =
            ImageView(this).apply {
                setImageResource(R.drawable.ic_vakhta_logo)
                contentDescription = getString(R.string.app_name)
                layoutParams =
                    LinearLayout.LayoutParams(dp(42f), dp(42f)).apply { marginEnd = dp(10f) }
            }
        val titleCol =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams =
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
        titleCol.addView(
            TextView(this).apply {
                text = getString(R.string.app_name)
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                textSize = 20f
                setTextColor(getColor(R.color.text))
            }
        )
        titleCol.addView(
            TextView(this).apply {
                text = getString(R.string.app_subtitle)
                typeface = Typeface.MONOSPACE
                textSize = 11.5f
                setTextColor(getColor(R.color.muted))
            }
        )
        titleCol.addView(
            TextView(this).apply {
                text = currentBuildInfo().badgeText()
                typeface = Typeface.MONOSPACE
                textSize = 10.5f
                setTextColor(getColor(R.color.cyan))
                setPadding(0, dp(2f), 0, 0)
                setOnClickListener { toggleBuildInfoTooltip(infoBtn) }
            }
        )
        infoBtn =
            ImageButton(this).apply {
                setImageResource(R.drawable.ic_info)
                contentDescription = getString(R.string.build_info_desc)
                tooltipText = currentBuildInfo().compactTooltipText()
                setBackgroundResource(R.drawable.bg_btn)
                scaleType = ImageView.ScaleType.CENTER_INSIDE
                setPadding(dp(8f), dp(8f), dp(8f), dp(8f))
                layoutParams =
                    LinearLayout.LayoutParams(dp(36f), dp(36f)).apply { marginEnd = dp(6f) }
                setOnClickListener { toggleBuildInfoTooltip(this) }
            }
        val serverToggleBtn =
            smallButton("Server", R.drawable.bg_btn, getColor(R.color.cyan)) {
                serverRow.visibility =
                    if (serverRow.visibility == View.VISIBLE) View.GONE else View.VISIBLE
            }
        header.addView(logo)
        header.addView(titleCol)
        header.addView(infoBtn)
        header.addView(serverToggleBtn)
        outer.addView(header, matchWrap())

        // Collapsible server URL row
        serverRow =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                visibility = View.GONE
                setBackgroundResource(R.drawable.bg_card)
                setPadding(dp(12f), dp(10f), dp(12f), dp(12f))
                layoutParams = matchWrapWithBottom(dp(10f))
            }
        serverRow.addView(fieldLabel(getString(R.string.server_url_label)))
        val serverInputRow =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
        serverUrlInput =
            styledInput(getString(R.string.server_url_default)).apply {
                setText(store.getServerUrl())
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
                layoutParams =
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                        marginEnd = dp(6f)
                    }
            }
        val probeBtn =
            smallButton("Apply", R.drawable.bg_btn_primary, getColor(R.color.text)) {
                val raw = currentServerUrl()
                try {
                    val norm = TabnetUrls.normalizeBaseUrl(raw)
                    serverUrlInput.setText(norm)
                    store.setServerUrl(norm)
                    controller.refreshKnockConfig(norm)
                    hardwareIdentity?.let {
                        controller.refreshHardwareEnrollment(norm, it.fingerprint)
                    }
                    Toast.makeText(this, "Server set to $norm", Toast.LENGTH_SHORT).show()
                } catch (e: Throwable) {
                    Toast.makeText(this, "Invalid URL: ${e.message}", Toast.LENGTH_SHORT).show()
                }
            }
        serverInputRow.addView(serverUrlInput)
        serverInputRow.addView(probeBtn)
        serverRow.addView(serverInputRow, matchWrap())
        outer.addView(serverRow)

        // Knock request card
        knockCard = buildKnockCard()
        waitingCard = buildWaitingCard().also { it.visibility = View.GONE }

        outer.addView(knockCard, matchWrap())
        outer.addView(waitingCard, matchWrap())

        return ScrollView(this).apply {
            isFillViewport = true
            if (Build.VERSION.SDK_INT >= 31) {
                scrollCaptureHint = View.SCROLL_CAPTURE_HINT_INCLUDE
            }
            addView(outer, matchWrap())
        }
    }

    private fun buildKnockCard(): LinearLayout {
        val card =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundResource(R.drawable.bg_card)
                setPadding(dp(14f), dp(14f), dp(14f), dp(16f))
            }

        cardTitle =
            TextView(this).apply {
                text = getString(R.string.open_shell_title)
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                textSize = 16.5f
                setTextColor(getColor(R.color.text))
                setPadding(0, 0, 0, dp(8f))
            }
        card.addView(cardTitle)

        // Saved profiles bar
        val profileSelectRow =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = matchWrapWithBottom(dp(6f))
            }
        profileSpinner =
            Spinner(this).apply {
                setBackgroundResource(R.drawable.bg_input)
                setPadding(dp(8f), dp(6f), dp(8f), dp(6f))
                layoutParams =
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                        marginEnd = dp(6f)
                    }
                onItemSelectedListener =
                    object : AdapterView.OnItemSelectedListener {
                        override fun onItemSelected(
                            parent: AdapterView<*>?,
                            view: View?,
                            position: Int,
                            id: Long,
                        ) {
                            if (suppressProfileSelect) return
                            if (position <= 0) {
                                deleteProfileBtn.isEnabled = false
                                return
                            }
                            val selectedName = profileNames.getOrNull(position - 1) ?: return
                            val profiles = store.loadProfiles()
                            val profile = profiles[selectedName]
                            deleteProfileBtn.isEnabled = profile != null
                            if (profile != null) {
                                profileNameInput.setText(selectedName)
                                applyProfileToForm(profile)
                                store.setLastProfile(selectedName)
                                flashProfileStatus("Loaded profile \"$selectedName\"")
                            }
                        }

                        override fun onNothingSelected(parent: AdapterView<*>?) {}
                    }
            }
        deleteProfileBtn =
            smallButton(
                    getString(R.string.delete_profile),
                    R.drawable.bg_btn_danger,
                    getColor(R.color.btn_danger_text),
                ) {
                    deleteSelectedProfile()
                }
                .apply { isEnabled = false }
        profileSelectRow.addView(profileSpinner)
        profileSelectRow.addView(deleteProfileBtn)
        card.addView(profileSelectRow)

        val profileSaveRow =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = matchWrapWithBottom(dp(4f))
            }
        profileNameInput =
            styledInput(getString(R.string.profile_name_hint)).apply {
                layoutParams =
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                        marginEnd = dp(6f)
                    }
            }
        val saveProfileBtn =
            smallButton(
                getString(R.string.save_profile),
                R.drawable.bg_btn,
                getColor(R.color.text),
            ) {
                saveCurrentProfile()
            }
        profileSaveRow.addView(profileNameInput)
        profileSaveRow.addView(saveProfileBtn)
        card.addView(profileSaveRow)

        profileStatus =
            TextView(this).apply {
                visibility = View.GONE
                typeface = Typeface.MONOSPACE
                textSize = 11.5f
                setTextColor(getColor(R.color.cyan))
                setPadding(0, dp(2f), 0, dp(4f))
            }
        card.addView(profileStatus, matchWrap())

        // Single primary action: Sign In (hardware key) when enrolled, Request Escalation when
        // selected permissions exceed the enrolled ceiling, or Enroll Device before enrollment.
        primaryActionBtn =
            Button(this).apply {
                text = getString(R.string.request_approval)
                isAllCaps = false
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                textSize = 14f
                setTextColor(getColor(R.color.text))
                setBackgroundResource(R.drawable.bg_btn_primary)
                setPadding(dp(16f), dp(12f), dp(16f), dp(12f))
                layoutParams =
                    LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                        )
                        .apply {
                            topMargin = dp(8f)
                            bottomMargin = dp(6f)
                        }
                setOnClickListener {
                    val state = controller.state
                    val enrolled = state.hardwareEnrolled && hardwareIdentity != null
                    if (enrolled) {
                        val missing = missingEnrolledPermissions(state)
                        if (missing.isNotEmpty()) {
                            handleRequestEscalation(missing)
                        } else {
                            handleHardwareSignIn(filterToEnrolled = false)
                        }
                    } else {
                        handleSubmitKnock()
                    }
                }
            }
        card.addView(primaryActionBtn)

        secondaryActionBtn =
            Button(this).apply {
                visibility = View.GONE
                text = getString(R.string.signin_without_escalation_btn)
                isAllCaps = false
                typeface = Typeface.MONOSPACE
                textSize = 12.5f
                setTextColor(getColor(R.color.text))
                setBackgroundResource(R.drawable.bg_btn)
                setPadding(dp(14f), dp(9f), dp(14f), dp(9f))
                layoutParams =
                    LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                        )
                        .apply { bottomMargin = dp(8f) }
                setOnClickListener { handleHardwareSignIn(filterToEnrolled = true) }
            }
        card.addView(secondaryActionBtn)

        escalationBanner =
            TextView(this).apply {
                visibility = View.GONE
                typeface = Typeface.MONOSPACE
                textSize = 11.5f
                setTextColor(getColor(R.color.amber))
                setBackgroundResource(R.drawable.bg_warning)
                setPadding(dp(10f), dp(8f), dp(10f), dp(8f))
                layoutParams =
                    LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                        )
                        .apply { bottomMargin = dp(8f) }
            }
        card.addView(escalationBanner)

        errorBanner =
            TextView(this).apply {
                visibility = View.GONE
                typeface = Typeface.MONOSPACE
                textSize = 12f
                setTextColor(getColor(R.color.error_text))
                setBackgroundResource(R.drawable.bg_error)
                setPadding(dp(10f), dp(8f), dp(10f), dp(8f))
                layoutParams =
                    LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                        )
                        .apply { bottomMargin = dp(6f) }
            }
        card.addView(errorBanner)

        // Device / Operator Name (hidden once device is enrolled) & Session Lifetime
        nameWrap =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
            }
        nameWrap.addView(fieldLabel(getString(R.string.your_name_label)))
        nameInput = styledInput(getString(R.string.your_name_hint))
        nameWrap.addView(nameInput, matchWrap())
        card.addView(nameWrap, matchWrap())

        card.addView(fieldLabel(getString(R.string.lifetime_label)))
        ttlSpinner =
            Spinner(this).apply {
                setBackgroundResource(R.drawable.bg_input)
                setPadding(dp(8f), dp(6f), dp(8f), dp(6f))
                adapter = darkSpinnerAdapter(TabnetPermissions.TTL_OPTIONS.map { it.second })
                setSelection(1) // 15 minutes default
            }
        card.addView(ttlSpinner, matchWrap())

        card.addView(fieldLabel(getString(R.string.reason_label)))
        reasonInput = styledInput(getString(R.string.reason_hint))
        card.addView(reasonInput, matchWrap())

        card.addView(fieldLabel(getString(R.string.sessions_label)))
        sessionsInput = styledInput(getString(R.string.sessions_hint))
        card.addView(sessionsInput, matchWrap())

        doorbellWrap =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                visibility = View.GONE
            }
        doorbellWrap.addView(fieldLabel(getString(R.string.doorbell_label)))
        doorbellInput =
            styledInput(getString(R.string.doorbell_hint)).apply {
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            }
        doorbellWrap.addView(doorbellInput, matchWrap())
        card.addView(doorbellWrap, matchWrap())

        // Requested Privileges box
        val permBox =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundResource(R.drawable.bg_input)
                setPadding(dp(10f), dp(10f), dp(10f), dp(10f))
                layoutParams =
                    LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                        )
                        .apply { topMargin = dp(12f) }
            }
        permBox.addView(
            TextView(this).apply {
                text = getString(R.string.privileges_label)
                typeface = Typeface.MONOSPACE
                textSize = 12f
                setTextColor(getColor(R.color.muted))
                setPadding(0, 0, 0, dp(8f))
            }
        )
        val presetRow =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = matchWrapWithBottom(dp(8f))
            }
        presetRow.addView(
            smallButton(
                getString(R.string.preset_read_only),
                R.drawable.bg_btn,
                getColor(R.color.text),
            ) {
                setSelectedPermissions(TabnetPermissions.PRESET_READ_ONLY)
            },
            wrapWithEndMargin(dp(8f)),
        )
        presetRow.addView(
            smallButton(
                getString(R.string.preset_control_all),
                R.drawable.bg_btn,
                getColor(R.color.text),
            ) {
                setSelectedPermissions(TabnetPermissions.PRESET_CONTROL_ALL)
            }
        )
        permBox.addView(presetRow)

        for (spec in TabnetPermissions.ALL) {
            val cb =
                CheckBox(this).apply {
                    text = spec.displayLabel
                    isChecked = spec.defaultChecked
                    typeface = Typeface.MONOSPACE
                    textSize = 12f
                    setTextColor(getColor(R.color.text))
                    setPadding(dp(4f), dp(3f), dp(4f), dp(3f))
                    setOnCheckedChangeListener { _, _ ->
                        if (!suppressPermCheck) {
                            updateEscalationUi(controller.state)
                        }
                    }
                }
            permCheckboxes[spec.id] = cb
            permBox.addView(cb, matchWrap())
        }
        card.addView(permBox)

        return card
    }

    private fun buildWaitingCard(): LinearLayout {
        val card =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                setBackgroundResource(R.drawable.bg_card)
                setPadding(dp(16f), dp(16f), dp(16f), dp(18f))
            }

        val headerRow =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = matchWrapWithBottom(dp(12f))
            }
        val pill =
            TextView(this).apply {
                text = getString(R.string.awaiting_approval)
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                textSize = 11f
                setTextColor(getColor(R.color.amber))
                setBackgroundResource(R.drawable.bg_pill_amber)
                setPadding(dp(10f), dp(4f), dp(10f), dp(4f))
            }
        val spacer = View(this).apply { layoutParams = LinearLayout.LayoutParams(0, 1, 1f) }
        waitingCountdown =
            TextView(this).apply {
                typeface = Typeface.MONOSPACE
                textSize = 12f
                setTextColor(getColor(R.color.muted))
            }
        headerRow.addView(pill)
        headerRow.addView(spacer)
        headerRow.addView(waitingCountdown)
        card.addView(headerRow)

        card.addView(
            TextView(this).apply {
                text = getString(R.string.verify_sas_title)
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                textSize = 16f
                gravity = Gravity.CENTER
                setTextColor(getColor(R.color.text))
            }
        )

        waitingSas =
            TextView(this).apply {
                text = "---"
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                textSize = 32f
                letterSpacing = 0.16f
                gravity = Gravity.CENTER
                setTextColor(getColor(R.color.amber))
                setBackgroundResource(R.drawable.bg_sas)
                setPadding(dp(24f), dp(14f), dp(24f), dp(14f))
                layoutParams =
                    LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                        )
                        .apply {
                            topMargin = dp(14f)
                            bottomMargin = dp(14f)
                        }
            }
        card.addView(waitingSas)

        waitingReqDesc =
            TextView(this).apply {
                typeface = Typeface.MONOSPACE
                textSize = 12f
                gravity = Gravity.CENTER
                setTextColor(getColor(R.color.muted))
            }
        card.addView(waitingReqDesc, matchWrapWithBottom(dp(10f)))

        waitingApproveCmd =
            TextView(this).apply {
                typeface = Typeface.MONOSPACE
                textSize = 12.5f
                setTextColor(getColor(R.color.cyan))
                setBackgroundResource(R.drawable.bg_input)
                setPadding(dp(12f), dp(10f), dp(12f), dp(10f))
                setTextIsSelectable(true)
            }
        card.addView(waitingApproveCmd, matchWrapWithBottom(dp(12f)))

        val actions =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER
            }
        actions.addView(
            smallButton(
                getString(R.string.copy_command),
                R.drawable.bg_btn,
                getColor(R.color.text),
            ) {
                val cmd = waitingApproveCmd.text.toString()
                if (cmd.isNotBlank()) {
                    copyToClipboard("vakhta approve", cmd)
                    Toast.makeText(this, getString(R.string.copied_command), Toast.LENGTH_SHORT)
                        .show()
                }
            },
            wrapWithEndMargin(dp(10f)),
        )
        actions.addView(
            smallButton(
                getString(R.string.cancel_request),
                R.drawable.bg_btn_danger,
                getColor(R.color.btn_danger_text),
            ) {
                controller.disconnectSession("Cancelled pending access request.")
            }
        )
        card.addView(actions)

        return card
    }

    private fun buildShellView(): LinearLayout {
        val container =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundColor(getColor(R.color.terminal_bg))
            }

        terminalView =
            TerminalView(this, controller.terminal).apply {
                setFontSizeSp(store.getFontSizeSp(), notify = false)
                callbacks =
                    object : TerminalView.Callbacks {
                        override fun onInput(data: String) {
                            controller.sendShellInput(data)
                        }

                        override fun onDimensionsChanged(cols: Int, rows: Int) {
                            controller.sendShellResize(cols, rows)
                        }

                        override fun onFontSizeChanged(sp: Float) {
                            store.setFontSizeSp(sp)
                        }

                        override fun onLongPressMenu() {
                            showTerminalActionsDialog()
                        }

                        override fun consumeCtrl(): Boolean = extraKeysBar.consumeCtrl()

                        override fun consumeAlt(): Boolean = extraKeysBar.consumeAlt()
                    }
            }

        val divider =
            View(this).apply {
                setBackgroundColor(getColor(R.color.border))
                layoutParams =
                    LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1f))
            }

        extraKeysBar =
            ExtraKeysBar(
                    context = this,
                    initialStacked = store.isExtraKeysStacked(),
                    onSpecialKey = { key ->
                        val ctrl = extraKeysBar.consumeCtrl()
                        val alt = extraKeysBar.consumeAlt()
                        val seq =
                            KeyEncoder.encodeSpecial(
                                key = key,
                                applicationCursorKeys = controller.terminal.applicationCursorKeys,
                                ctrl = ctrl,
                                alt = alt,
                            )
                        terminalView.scrollToBottom()
                        controller.sendShellInput(seq)
                    },
                    onRawSeq = { seq ->
                        terminalView.scrollToBottom()
                        controller.sendShellInput(seq)
                    },
                    onPaste = { pasteFromClipboard() },
                    onFontStep = { delta ->
                        val next = (terminalView.getFontSizeSp() + delta).coerceIn(8f, 24f)
                        terminalView.setFontSizeSp(next, notify = true)
                    },
                    onLayoutModeChanged = { stacked -> store.setExtraKeysStacked(stacked) },
                )
                .apply {
                    if (Build.VERSION.SDK_INT >= 31) {
                        scrollCaptureHint = View.SCROLL_CAPTURE_HINT_EXCLUDE_DESCENDANTS
                    }
                }

        container.addView(
            terminalView,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f),
        )
        container.addView(divider)
        container.addView(extraKeysBar, matchWrap())
        return container
    }

    override fun onStateChanged(state: SessionUiState) {
        if (state.appExitRequested) {
            controller.consumeAppExit()
            finishAndRemoveTask()
            return
        }
        doorbellWrap.visibility = if (state.doorbellRequired) View.VISIBLE else View.GONE

        when (state.phase) {
            SessionPhase.ONBOARDING -> {
                vpnConsentInFlight = false
                topBar.visibility = View.GONE
                partialGrantBanner.visibility = View.GONE
                shellContainer.visibility = View.GONE
                onboardScroll.visibility = View.VISIBLE
                knockCard.visibility = View.VISIBLE
                waitingCard.visibility = View.GONE
                val enrolled = state.hardwareEnrolled && hardwareIdentity != null
                val willEnrollHw = hardwareIdentity != null && store.isEnrollOnKnockEnabled()
                cardTitle.text =
                    when {
                        enrolled -> getString(R.string.open_shell_title)
                        willEnrollHw -> getString(R.string.enroll_device_title)
                        else -> getString(R.string.request_title)
                    }
                nameWrap.visibility = if (enrolled) View.GONE else View.VISIBLE
                updateEscalationUi(state)
                if (!state.errorMessage.isNullOrBlank()) {
                    errorBanner.visibility = View.VISIBLE
                    errorBanner.text = state.errorMessage
                } else {
                    errorBanner.visibility = View.GONE
                }
            }
            SessionPhase.WAITING_APPROVAL -> {
                vpnConsentInFlight = false
                topBar.visibility = View.GONE
                partialGrantBanner.visibility = View.GONE
                shellContainer.visibility = View.GONE
                onboardScroll.visibility = View.VISIBLE
                knockCard.visibility = View.GONE
                waitingCard.visibility = View.VISIBLE
                waitingCountdown.setTextIfChanged(state.waitingCountdownText)
                waitingSas.setTextIfChanged(state.sasCode)
                waitingReqDesc.setTextIfChanged(
                    if (state.escalationRequested) {
                        "Escalation request ${state.requestId} has been pushed to approvers. Confirm the SAS code above matches. Approve once without --enroll-device, or save permanently to this device with:"
                    } else {
                        "Request ${state.requestId} has been pushed to approvers. Confirm the SAS code above matches, then authorize with:"
                    }
                )
                waitingApproveCmd.setTextIfChanged(
                    if (state.enrollDeviceRequested) {
                        "vakhta tab-requests approve ${state.requestId} --enroll-device"
                    } else {
                        "vakhta tab-requests approve ${state.requestId}"
                    }
                )
            }
            SessionPhase.ACTIVE_SHELL -> {
                onboardScroll.visibility = View.GONE
                topBar.visibility = View.VISIBLE
                shellContainer.visibility = View.VISIBLE

                if (!state.partialGrantWarning.isNullOrBlank()) {
                    partialGrantBanner.visibility = View.VISIBLE
                    partialGrantBanner.setTextIfChanged("⚠ ${state.partialGrantWarning}")
                } else {
                    partialGrantBanner.visibility = View.GONE
                }

                val dotColor =
                    when (state.connState) {
                        ShellConnState.LIVE -> getColor(R.color.green)
                        ShellConnState.CLOSED -> getColor(R.color.red)
                        ShellConnState.CONNECTING,
                        ShellConnState.RECONNECTING -> getColor(R.color.yellow)
                    }
                if (dotColor != lastDotColor) {
                    lastDotColor = dotColor
                    connDot.background = makeCircleDrawable(dotColor)
                }
                val ttlDisplay =
                    if (state.ttlText.isNotEmpty()) {
                        "${state.ttlText}  •  ${state.connStatusText}"
                    } else {
                        state.connStatusText
                    }
                hudTtl.setTextIfChanged(ttlDisplay)

                if (state.vpnConsentNeeded && !vpnConsentInFlight) {
                    val prep = VpnService.prepare(this)
                    if (prep != null) {
                        vpnConsentInFlight = true
                        vpnConsentRequestedAtMs = System.currentTimeMillis()
                        @Suppress("DEPRECATION") startActivityForResult(prep, 1002)
                    } else {
                        controller.onVpnConsentGranted()
                    }
                }
                if (lastPhase != SessionPhase.ACTIVE_SHELL) {
                    terminalView.post {
                        terminalView.recomputeDimsIfLaidOut()
                        terminalView.requestFocusAndKeyboard()
                    }
                }
            }
        }
        lastPhase = state.phase
    }

    private fun handleSubmitKnock() {
        val requesterName = nameInput.text.toString().trim()
        if (requesterName.isEmpty()) {
            errorBanner.visibility = View.VISIBLE
            errorBanner.text = "Enter your name first."
            nameInput.requestFocus()
            return
        }
        val selectedPerms = getSelectedPermissions()
        if (selectedPerms.isEmpty()) {
            errorBanner.visibility = View.VISIBLE
            errorBanner.text = "Select at least one privilege."
            return
        }
        val ttlIdx =
            ttlSpinner.selectedItemPosition.coerceIn(0, TabnetPermissions.TTL_OPTIONS.lastIndex)
        val ttlSecs = TabnetPermissions.TTL_OPTIONS[ttlIdx].first
        val reason = reasonInput.text.toString().trim()
        val sessions = KnockRequest.parseSessionScope(sessionsInput.text.toString())
        val doorbell = doorbellInput.text.toString().trim().takeIf { it.isNotEmpty() }

        val serverUrl = currentServerUrl()
        store.setServerUrl(serverUrl)
        requestNotificationPermissionIfNeeded()

        val enrollment =
            if (store.isEnrollOnKnockEnabled()) {
                try {
                    val id =
                        hardwareIdentity
                            ?: HardwareKeyAuth.ensureIdentity().also {
                                hardwareIdentity = it
                            }
                    id.toEnrollmentPayload(requesterName)
                } catch (_: Throwable) {
                    null
                }
            } else {
                null
            }

        controller.submitKnock(
            serverUrl = serverUrl,
            request =
                KnockRequest(
                    requesterName = requesterName,
                    reason = reason,
                    requestedTtlSecs = ttlSecs,
                    requestedSessionIds = sessions,
                    requestedPermissions = selectedPerms,
                    doorbellCode = doorbell,
                    deviceEnrollment = enrollment,
                ),
        )
    }

    private fun missingEnrolledPermissions(state: SessionUiState): List<String> {
        if (!state.hardwareEnrolled || state.hardwareDefaultPermissions.isEmpty()) {
            return emptyList()
        }
        return getSelectedPermissions().filter { it !in state.hardwareDefaultPermissions }
    }

    private fun updateEscalationUi(state: SessionUiState) {
        val enrolled = state.hardwareEnrolled && hardwareIdentity != null
        val willEnrollHw = hardwareIdentity != null && store.isEnrollOnKnockEnabled()
        val ceiling = if (enrolled) state.hardwareDefaultPermissions else emptySet()

        for (spec in TabnetPermissions.ALL) {
            val cb = permCheckboxes[spec.id] ?: continue
            val needsEsc = ceiling.isNotEmpty() && spec.id !in ceiling
            cb.text =
                if (needsEsc) {
                    "${spec.displayLabel}  [escalation]"
                } else {
                    spec.displayLabel
                }
            cb.setTextColor(getColor(if (needsEsc) R.color.amber else R.color.text))
        }

        val missing = if (enrolled) missingEnrolledPermissions(state) else emptyList()
        primaryActionBtn.isEnabled = !state.submitting
        secondaryActionBtn.isEnabled = !state.submitting

        if (enrolled && missing.isNotEmpty()) {
            primaryActionBtn.text =
                if (state.submitting) "Requesting escalation…"
                else getString(R.string.request_escalation_btn)
            secondaryActionBtn.visibility = View.VISIBLE
            escalationBanner.visibility = View.VISIBLE
            escalationBanner.text =
                "⚠ Not enrolled on this device: ${missing.joinToString(", ")}. Request escalation for approver review (approve with --enroll-device to save permanently), or sign in without them."
        } else {
            secondaryActionBtn.visibility = View.GONE
            escalationBanner.visibility = View.GONE
            primaryActionBtn.text =
                when {
                    state.submitting && enrolled -> "Signing in…"
                    state.submitting && willEnrollHw -> "Enrolling…"
                    state.submitting -> "Submitting…"
                    enrolled -> getString(R.string.hw_signin_btn)
                    willEnrollHw -> getString(R.string.enroll_device_btn)
                    else -> getString(R.string.request_approval)
                }
        }
    }

    private fun handleRequestEscalation(missingPerms: List<String>) {
        val selectedPerms = getSelectedPermissions()
        if (selectedPerms.isEmpty()) {
            errorBanner.visibility = View.VISIBLE
            errorBanner.text = "Select at least one privilege."
            return
        }
        val state = controller.state
        val requesterName =
            state.hardwareDeviceLabel.ifBlank {
                nameInput.text.toString().trim().ifEmpty { "Mobile Device" }
            }
        val ttlIdx =
            ttlSpinner.selectedItemPosition.coerceIn(0, TabnetPermissions.TTL_OPTIONS.lastIndex)
        val ttlSecs = TabnetPermissions.TTL_OPTIONS[ttlIdx].first
        val userReason = reasonInput.text.toString().trim()
        val reason =
            if (userReason.isNotEmpty()) {
                "$userReason (escalation: ${missingPerms.joinToString(", ")})"
            } else {
                "Permission escalation: ${missingPerms.joinToString(", ")}"
            }
        val sessions = KnockRequest.parseSessionScope(sessionsInput.text.toString())
        val doorbell = doorbellInput.text.toString().trim().takeIf { it.isNotEmpty() }
        val serverUrl = currentServerUrl()
        store.setServerUrl(serverUrl)
        requestNotificationPermissionIfNeeded()

        val enrollment =
            try {
                val id =
                    hardwareIdentity
                        ?: HardwareKeyAuth.ensureIdentity().also {
                            hardwareIdentity = it
                        }
                id.toEnrollmentPayload(requesterName)
            } catch (_: Throwable) {
                null
            }

        controller.submitKnock(
            serverUrl = serverUrl,
            request =
                KnockRequest(
                    requesterName = requesterName,
                    reason = reason,
                    requestedTtlSecs = ttlSecs,
                    requestedSessionIds = sessions,
                    requestedPermissions = selectedPerms,
                    doorbellCode = doorbell,
                    deviceEnrollment = enrollment,
                ),
            isEscalation = true,
        )
    }

    private fun handleHardwareSignIn(filterToEnrolled: Boolean = false) {
        val hw = hardwareIdentity
        if (hw != null && hw.pinEnforced && Build.VERSION.SDK_INT >= 30) {
            errorBanner.visibility = View.GONE
            try {
                val prompt =
                    BiometricPrompt.Builder(this)
                        .setTitle("Unlock vakhta hardware key")
                        .setSubtitle("Enter your device PIN to sign in with ${hw.securityLabel}")
                        .setAllowedAuthenticators(BiometricManager.Authenticators.DEVICE_CREDENTIAL)
                        .build()
                prompt.authenticate(
                    CancellationSignal(),
                    mainExecutor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(
                            result: BiometricPrompt.AuthenticationResult
                        ) {
                            runHardwareSignIn(filterToEnrolled)
                        }

                        override fun onAuthenticationError(
                            errorCode: Int,
                            errString: CharSequence,
                        ) {
                            errorBanner.visibility = View.VISIBLE
                            errorBanner.text = "PIN verification cancelled: $errString"
                        }
                    },
                )
            } catch (err: Throwable) {
                errorBanner.visibility = View.VISIBLE
                errorBanner.text = "PIN prompt failed: ${err.message ?: err.javaClass.simpleName}"
            }
            return
        }
        runHardwareSignIn(filterToEnrolled)
    }

    private fun runHardwareSignIn(filterToEnrolled: Boolean = false) {
        val rawSelected = getSelectedPermissions()
        val ceiling = controller.state.hardwareDefaultPermissions
        val selectedPerms =
            if (filterToEnrolled && ceiling.isNotEmpty()) {
                rawSelected.filter { it in ceiling }
            } else {
                rawSelected
            }
        if (selectedPerms.isEmpty()) {
            errorBanner.visibility = View.VISIBLE
            errorBanner.text = "No enrolled permissions selected. Use Request Escalation instead."
            return
        }
        val ttlIdx =
            ttlSpinner.selectedItemPosition.coerceIn(0, TabnetPermissions.TTL_OPTIONS.lastIndex)
        val ttlSecs = TabnetPermissions.TTL_OPTIONS[ttlIdx].first
        val reason = reasonInput.text.toString().trim()
        val sessions = KnockRequest.parseSessionScope(sessionsInput.text.toString())
        val serverUrl = currentServerUrl()
        store.setServerUrl(serverUrl)
        requestNotificationPermissionIfNeeded()
        controller.hardwareSignIn(
            serverUrl = serverUrl,
            ttlSecs = ttlSecs,
            requestedSessionIds = sessions,
            requestedPermissions = selectedPerms,
            reason = reason,
        )
    }

    private fun initHardwareIdentityAsync() {
        Thread(
                {
                    try {
                        val id = HardwareKeyAuth.ensureIdentity()
                        mainHandler.post {
                            hardwareIdentity = id
                            hardwareKeyError = null
                            infoBtn.tooltipText = currentBuildInfo().compactTooltipText()
                            onStateChanged(controller.state)
                            controller.refreshHardwareEnrollment(currentServerUrl(), id.fingerprint)
                        }
                    } catch (e: Throwable) {
                        mainHandler.post {
                            hardwareKeyError = e.message ?: e.javaClass.simpleName
                        }
                    }
                },
                "vakhta-hwkey-init",
            )
            .apply { isDaemon = true }
            .start()
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 1002) {
            vpnConsentInFlight = false
            if (resultCode == RESULT_OK) {
                controller.onVpnConsentGranted()
            } else {
                val elapsedMs = System.currentTimeMillis() - vpnConsentRequestedAtMs
                controller.onVpnConsentDenied(instantReject = elapsedMs < 350L)
            }
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_MIC_PERMISSION) {
            controller.onMicPermissionResult()
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (
            Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
                    PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(
                arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                REQ_NOTIF_PERMISSION,
            )
        }
    }

    private fun currentBuildInfo(): BuildInfoSnapshot {
        val hwSummary =
            hardwareIdentity?.let {
                val status = if (controller.state.hardwareEnrolled) "enrolled" else "not enrolled"
                val pinTag = if (it.pinEnforced) " · PIN" else ""
                "${it.securityLabel}$pinTag ($status) · ${it.fingerprint.take(19)}…"
            } ?: hardwareKeyError?.let { "unavailable ($it)" }
        return BuildInfoSnapshot(
            versionName = BuildMetadata.VERSION_NAME,
            versionCode = BuildMetadata.VERSION_CODE,
            gitShortRev = BuildMetadata.GIT_SHORT_REV,
            gitFullRev = BuildMetadata.GIT_FULL_REV,
            gitDirty = BuildMetadata.GIT_DIRTY,
            commitTimestampUtc = BuildMetadata.COMMIT_TIMESTAMP_UTC,
            minSdk = BuildMetadata.MIN_SDK,
            targetSdk = BuildMetadata.TARGET_SDK,
            compileSdk = BuildMetadata.COMPILE_SDK,
            hardwareSummary = hwSummary,
        )
    }

    private fun toggleBuildInfoTooltip(anchor: View) {
        val existing = buildInfoPopup
        if (existing != null && existing.isShowing) {
            existing.dismiss()
            buildInfoPopup = null
            return
        }

        val info = currentBuildInfo()
        val detail = info.detailedTooltipText()
        anchor.tooltipText = info.compactTooltipText()

        val card =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundResource(R.drawable.bg_card)
                setPadding(dp(12f), dp(10f), dp(12f), dp(10f))
                elevation = dp(8f).toFloat()
            }
        val titleRow =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = matchWrapWithBottom(dp(6f))
            }
        titleRow.addView(
            TextView(this).apply {
                text = getString(R.string.build_info_desc)
                typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                textSize = 12f
                setTextColor(getColor(R.color.cyan))
                layoutParams =
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
        )
        titleRow.addView(
            smallButton(
                getString(R.string.copy_build_info),
                R.drawable.bg_btn,
                getColor(R.color.text),
            ) {
                copyToClipboard("vakhta build info", detail)
                Toast.makeText(this, getString(R.string.copied_build_info), Toast.LENGTH_SHORT)
                    .show()
            }
        )
        card.addView(titleRow)
        card.addView(
            TextView(this).apply {
                text = detail
                typeface = Typeface.MONOSPACE
                textSize = 11.5f
                setTextColor(getColor(R.color.text))
                setLineSpacing(dp(2f).toFloat(), 1f)
            },
            matchWrap(),
        )

        val hwId = hardwareIdentity
        if (hwId != null) {
            val divider =
                View(this).apply {
                    setBackgroundColor(getColor(R.color.border))
                    layoutParams =
                        LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams.MATCH_PARENT,
                                dp(1f),
                            )
                            .apply {
                                topMargin = dp(8f)
                                bottomMargin = dp(8f)
                            }
                }
            card.addView(divider)

            val hwActionRow =
                LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                }
            hwActionRow.addView(
                smallButton(
                    getString(R.string.copy_public_key_btn),
                    R.drawable.bg_btn,
                    getColor(R.color.cyan),
                ) {
                    copyToClipboard("vakhta hardware public key", hwId.publicKeyPem)
                    Toast.makeText(
                            this,
                            "Copied ${hwId.securityLabel} public key PEM",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                },
                wrapWithEndMargin(dp(8f)),
            )
            if (controller.state.hardwareEnrolled) {
                hwActionRow.addView(
                    smallButton(
                        getString(R.string.manual_approval_btn),
                        R.drawable.bg_btn,
                        getColor(R.color.text),
                    ) {
                        buildInfoPopup?.dismiss()
                        buildInfoPopup = null
                        handleSubmitKnock()
                    }
                )
            }
            card.addView(hwActionRow, matchWrap())

            if (!controller.state.hardwareEnrolled) {
                card.addView(
                    CheckBox(this).apply {
                        text = getString(R.string.hw_enroll_checkbox)
                        isChecked = store.isEnrollOnKnockEnabled()
                        typeface = Typeface.MONOSPACE
                        textSize = 11.5f
                        setTextColor(getColor(R.color.muted))
                        setPadding(dp(2f), dp(6f), dp(2f), 0)
                        setOnCheckedChangeListener { _, checked ->
                            store.setEnrollOnKnockEnabled(checked)
                        }
                    },
                    matchWrap(),
                )
            }
        }

        val maxWidth = (resources.displayMetrics.widthPixels - dp(28f)).coerceAtLeast(dp(240f))
        val popup =
            PopupWindow(card, maxWidth, ViewGroup.LayoutParams.WRAP_CONTENT, true).apply {
                setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
                isOutsideTouchable = true
                elevation = dp(10f).toFloat()
                setOnDismissListener {
                    if (buildInfoPopup === this) {
                        buildInfoPopup = null
                    }
                }
            }
        buildInfoPopup = popup
        popup.showAsDropDown(anchor, -(maxWidth - anchor.width), dp(6f))
    }

    private fun showPermissionsDialog() {
        val st = controller.state
        val perms = st.grantedPermissions
        val scope =
            if (!st.grantedSessionIds.isNullOrEmpty()) {
                "Scope: ${st.grantedSessionIds.joinToString(", ")}"
            } else {
                "Scope: all approver sessions"
            }
        val body =
            if (perms.isEmpty()) {
                "None\n\n$scope"
            } else {
                perms.joinToString("\n") { "• $it" } + "\n\n$scope"
            }
        AlertDialog.Builder(this)
            .setTitle("Granted Permissions (${perms.size})")
            .setMessage(body)
            .setPositiveButton("Close", null)
            .show()
    }

    private fun showTerminalActionsDialog() {
        val layoutToggleLabel =
            if (extraKeysBar.isStacked) {
                "Extra keys: switch to single-row scroll"
            } else {
                "Extra keys: switch to stacked rows"
            }
        val items =
            arrayOf(
                "Paste from clipboard",
                "Copy visible screen",
                "Copy full scrollback",
                "Reset scroll to bottom",
                layoutToggleLabel,
            )
        AlertDialog.Builder(this)
            .setTitle("Terminal")
            .setItems(items) { _, which ->
                when (which) {
                    0 -> pasteFromClipboard()
                    1 -> {
                        copyToClipboard(
                            "vakhta screen",
                            controller.terminal.dumpPlainText(includeScrollback = false),
                        )
                        Toast.makeText(this, "Copied visible screen", Toast.LENGTH_SHORT).show()
                    }
                    2 -> {
                        copyToClipboard(
                            "vakhta scrollback",
                            controller.terminal.dumpPlainText(includeScrollback = true),
                        )
                        Toast.makeText(this, "Copied scrollback", Toast.LENGTH_SHORT).show()
                    }
                    3 -> terminalView.scrollToBottom()
                    4 ->
                        extraKeysBar.setStacked(
                            !extraKeysBar.isStacked,
                            animate = true,
                            notify = true,
                        )
                }
            }
            .show()
    }

    private fun pasteFromClipboard() {
        val cm = getSystemService(ClipboardManager::class.java) ?: return
        val clip = cm.primaryClip ?: return
        if (clip.itemCount <= 0) return
        val text = clip.getItemAt(0).coerceToText(this)?.toString().orEmpty()
        if (text.isEmpty()) return
        val encoded = KeyEncoder.encodePaste(text, controller.terminal.bracketedPasteMode)
        terminalView.scrollToBottom()
        controller.sendShellInput(encoded)
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(ClipboardManager::class.java) ?: return
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
    }

    // ---- Saved Profiles ----

    private fun restoreSavedProfiles() {
        val last = store.getLastProfile()
        val profiles = store.loadProfiles()
        if (last.isNotEmpty() && profiles.containsKey(last)) {
            renderProfileOptions(last, profiles)
            profileNameInput.setText(last)
            applyProfileToForm(profiles.getValue(last), refreshConfig = false)
        } else {
            renderProfileOptions("", profiles)
        }
    }

    private fun renderProfileOptions(
        selectedName: String,
        loadedProfiles: Map<String, KnockProfile>? = null,
    ) {
        val profiles = loadedProfiles ?: store.loadProfiles()
        profileNames = profiles.keys.sortedWith(String.CASE_INSENSITIVE_ORDER)
        val labels = ArrayList<String>(profileNames.size + 1)
        labels.add(if (profileNames.isNotEmpty()) "Saved profiles…" else "No saved profiles")
        labels.addAll(profileNames)

        suppressProfileSelect = true
        profileSpinner.adapter = darkSpinnerAdapter(labels)
        val idx = if (selectedName.isNotEmpty()) profileNames.indexOf(selectedName) + 1 else 0
        profileSpinner.setSelection(if (idx > 0) idx else 0)
        deleteProfileBtn.isEnabled = idx > 0
        profileSpinner.post { suppressProfileSelect = false }
    }

    private fun saveCurrentProfile() {
        val selectedFromSpinner =
            profileNames.getOrNull(profileSpinner.selectedItemPosition - 1).orEmpty()
        val profileName =
            profileNameInput.text.toString().trim().ifEmpty {
                selectedFromSpinner.ifEmpty { nameInput.text.toString().trim() }
            }
        if (profileName.isEmpty()) {
            flashProfileStatus("Enter a profile name first.")
            profileNameInput.requestFocus()
            return
        }
        val ttlIdx =
            ttlSpinner.selectedItemPosition.coerceIn(0, TabnetPermissions.TTL_OPTIONS.lastIndex)
        val profile =
            KnockProfile(
                name = nameInput.text.toString(),
                ttlSecs = TabnetPermissions.TTL_OPTIONS[ttlIdx].first,
                reason = reasonInput.text.toString(),
                sessions = sessionsInput.text.toString(),
                doorbell = doorbellInput.text.toString(),
                permissions = getSelectedPermissions(),
                serverUrl = currentServerUrl(),
            )
        val profiles = store.loadProfiles()
        profiles[profileName] = profile
        store.saveProfiles(profiles)
        store.setLastProfile(profileName)
        profileNameInput.setText(profileName)
        renderProfileOptions(profileName, profiles)
        flashProfileStatus("Saved profile \"$profileName\"")
    }

    private fun deleteSelectedProfile() {
        val idx = profileSpinner.selectedItemPosition
        if (idx <= 0) return
        val name = profileNames.getOrNull(idx - 1) ?: return
        val profiles = store.loadProfiles()
        profiles.remove(name)
        store.saveProfiles(profiles)
        if (profileNameInput.text.toString().trim() == name) {
            profileNameInput.setText("")
        }
        if (store.getLastProfile() == name) {
            store.setLastProfile(null)
        }
        renderProfileOptions("", profiles)
        flashProfileStatus("Deleted profile \"$name\"")
    }

    private fun applyProfileToForm(profile: KnockProfile, refreshConfig: Boolean = true) {
        nameInput.setText(profile.name)
        val ttlIndex =
            TabnetPermissions.TTL_OPTIONS.indexOfFirst { it.first == profile.ttlSecs }
                .takeIf { it >= 0 } ?: 1
        ttlSpinner.setSelection(ttlIndex)
        reasonInput.setText(profile.reason)
        sessionsInput.setText(profile.sessions)
        doorbellInput.setText(profile.doorbell)
        setSelectedPermissions(profile.permissions)
        if (profile.serverUrl.isNotBlank()) {
            serverUrlInput.setText(profile.serverUrl)
            store.setServerUrl(profile.serverUrl)
            if (refreshConfig) {
                controller.refreshKnockConfig(profile.serverUrl)
            }
        }
    }

    private fun flashProfileStatus(text: String) {
        profileStatus.text = text
        profileStatus.visibility = View.VISIBLE
        profileFlashRunnable?.let { mainHandler.removeCallbacks(it) }
        val hide = Runnable { profileStatus.visibility = View.GONE }
        profileFlashRunnable = hide
        mainHandler.postDelayed(hide, 2_200L)
    }

    private fun getSelectedPermissions(): List<String> =
        permCheckboxes.entries.filter { it.value.isChecked }.map { it.key }

    private fun setSelectedPermissions(perms: List<String>) {
        suppressPermCheck = true
        try {
            val set = perms.toHashSet()
            for ((id, cb) in permCheckboxes) {
                cb.isChecked = set.contains(id)
            }
        } finally {
            suppressPermCheck = false
        }
        updateEscalationUi(controller.state)
    }

    private fun currentServerUrl(): String =
        serverUrlInput.text.toString().trim().ifEmpty { TabnetUrls.DEFAULT_SERVER_URL }

    // ---- UI Builders ----

    private fun fieldLabel(label: String): TextView =
        TextView(this).apply {
            text = label
            typeface = Typeface.MONOSPACE
            textSize = 12f
            setTextColor(getColor(R.color.muted))
            setPadding(0, dp(10f), 0, dp(4f))
        }

    private fun styledInput(hintText: String): EditText =
        EditText(this).apply {
            hint = hintText
            typeface = Typeface.MONOSPACE
            textSize = 13f
            setTextColor(getColor(R.color.text))
            setHintTextColor(getColor(R.color.muted))
            setBackgroundResource(R.drawable.bg_input)
            setPadding(dp(10f), dp(9f), dp(10f), dp(9f))
            isSingleLine = true
        }

    private fun smallButton(
        label: String,
        bgRes: Int,
        textColor: Int,
        onClick: () -> Unit,
    ): Button =
        Button(this).apply {
            text = label
            isAllCaps = false
            typeface = Typeface.MONOSPACE
            textSize = 12f
            setTextColor(textColor)
            setBackgroundResource(bgRes)
            minHeight = 0
            minimumHeight = 0
            minWidth = 0
            minimumWidth = 0
            setPadding(dp(10f), dp(7f), dp(10f), dp(7f))
            setOnClickListener { onClick() }
        }

    private fun darkSpinnerAdapter(items: List<String>): ArrayAdapter<String> =
        object : ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, items) {
            override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                val v = super.getView(position, convertView, parent) as TextView
                v.typeface = Typeface.MONOSPACE
                v.textSize = 12.5f
                v.setTextColor(getColor(R.color.text))
                return v
            }

            override fun getDropDownView(
                position: Int,
                convertView: View?,
                parent: ViewGroup,
            ): View {
                val v = super.getDropDownView(position, convertView, parent) as TextView
                v.typeface = Typeface.MONOSPACE
                v.textSize = 13f
                v.setTextColor(getColor(R.color.text))
                v.setBackgroundColor(getColor(R.color.panel))
                v.setPadding(dp(12f), dp(10f), dp(12f), dp(10f))
                return v
            }
        }

    private fun makeCircleDrawable(color: Int): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(color)
            setStroke(dp(1f), Color.TRANSPARENT)
        }

    private fun matchWrap() =
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        )

    private fun matchWrapWithBottom(bottomPx: Int) =
        LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            )
            .apply { bottomMargin = bottomPx }

    private fun wrapWithEndMargin(endPx: Int) =
        LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            )
            .apply { marginEnd = endPx }

    private fun TextView.setTextIfChanged(value: CharSequence) {
        if (text.toString() != value.toString()) {
            text = value
        }
    }

    companion object {
        private const val REQ_NOTIF_PERMISSION = 1001
        private const val REQ_MIC_PERMISSION = 1003
    }
}
