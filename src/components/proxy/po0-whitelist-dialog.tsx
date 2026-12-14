import {
  AddRounded,
  CheckCircleOutlineRounded,
  DeleteOutlineRounded,
  EditOutlined,
  ErrorOutlineRounded,
  RefreshRounded,
  ShieldOutlined,
  VerifiedUserOutlined,
  VisibilityOutlined,
} from '@mui/icons-material'
import {
  Autocomplete,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  FormControl,
  FormControlLabel,
  IconButton,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  Switch,
  TextField,
  Typography,
  alpha,
} from '@mui/material'
import { useLockFn } from 'ahooks'
import dayjs from 'dayjs'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { po0StateQueryKey, usePo0State } from '@/hooks/use-po0'
import { useProxiesData } from '@/providers/app-data-context'
import {
  type Po0Entry,
  type Po0EntryInput,
  type Po0EntryStatus,
  checkPo0Entry,
  confirmActivePo0Entries,
  deletePo0Entry,
  updatePo0Settings,
  upsertPo0Entry,
  whitelistPo0Entry,
} from '@/services/cmds'
import { mutate } from '@/services/mutate'
import { showNotice } from '@/services/notice-service'

const AUTO_SLOT = 'auto'
const BUILTIN_NODES = new Set([
  'DIRECT',
  'REJECT',
  'REJECT-DROP',
  'PASS',
  'PASS-RULE',
  'COMPATIBLE',
])

const maskEndpoint = (endpoint: string) => {
  const trimmed = endpoint.trim()
  if (trimmed.length <= 14) return '***'
  return `${trimmed.slice(0, 18)}…${trimmed.slice(-6)}`
}

interface Po0EntryEditorDialogProps {
  initial?: Po0Entry | null
  availableNodes: string[]
  onClose: () => void
}

const Po0EntryEditorDialog = ({
  initial,
  availableNodes,
  onClose,
}: Po0EntryEditorDialogProps) => {
  const { t } = useTranslation()
  const [name, setName] = useState(initial?.name ?? '')
  const [endpoint, setEndpoint] = useState(initial?.endpoint ?? '')
  const [slotChoice, setSlotChoice] = useState<string>(
    initial?.slot != null ? String(initial.slot) : AUTO_SLOT,
  )
  const [boundNodes, setBoundNodes] = useState<string[]>(
    initial?.bound_nodes ?? [],
  )
  const [alwaysKeepAlive, setAlwaysKeepAlive] = useState(
    initial?.always_keep_alive ?? false,
  )
  const [enabled, setEnabled] = useState(initial?.enabled ?? true)
  const [saving, setSaving] = useState(false)

  const handleSave = useLockFn(async () => {
    if (!endpoint.trim()) {
      showNotice.error('proxies.page.po0.notifications.endpointRequired')
      return
    }
    setSaving(true)
    try {
      const slot =
        slotChoice === AUTO_SLOT ? null : Number.parseInt(slotChoice, 10)
      const payload: Po0EntryInput = {
        uid: initial?.uid ?? null,
        name: name.trim() || null,
        endpoint: endpoint.trim(),
        slot: Number.isInteger(slot) ? slot : null,
        bound_nodes: boundNodes,
        always_keep_alive: alwaysKeepAlive,
        enabled,
      }
      await mutate(() => upsertPo0Entry(payload), {
        id: `upsert-po0:${initial?.uid ?? 'new'}`,
        errorNotice: false,
        revalidate: [po0StateQueryKey],
      })
      showNotice.success('proxies.page.po0.notifications.saved')
      onClose()
    } catch (err) {
      showNotice.error(err)
    } finally {
      setSaving(false)
    }
  })

  return (
    <Dialog open={true} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>
        {initial
          ? t('proxies.page.po0.editor.editTitle')
          : t('proxies.page.po0.editor.addTitle')}
      </DialogTitle>
      <DialogContent sx={{ pt: 1 }}>
        <Stack spacing={1.75} sx={{ mt: 0.5 }}>
          <TextField
            label={t('proxies.page.po0.editor.name')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            size="small"
            fullWidth
          />
          <TextField
            label={t('proxies.page.po0.editor.endpoint')}
            placeholder="https://124.221.69.228/api/firewall/pgnfw_xxx | pgnfw_xxx"
            value={endpoint}
            onChange={(e) => setEndpoint(e.target.value)}
            size="small"
            fullWidth
            autoFocus
          />
          <FormControl size="small" fullWidth>
            <InputLabel>{t('proxies.page.po0.editor.slot')}</InputLabel>
            <Select
              value={slotChoice}
              label={t('proxies.page.po0.editor.slot')}
              onChange={(e) => setSlotChoice(e.target.value)}
            >
              <MenuItem value={AUTO_SLOT}>
                {t('proxies.page.po0.editor.slotAuto')}
              </MenuItem>
              {[0, 1, 2, 3, 4].map((slot) => (
                <MenuItem key={slot} value={String(slot)}>
                  {t('proxies.page.po0.editor.slotFixed', { slot })}
                </MenuItem>
              ))}
            </Select>
          </FormControl>

          <Autocomplete
            multiple
            freeSolo
            options={availableNodes}
            value={boundNodes}
            onChange={(_, value) =>
              setBoundNodes(
                value
                  .map((v) => v.trim())
                  .filter(
                    (v, idx, arr) => v.length > 0 && arr.indexOf(v) === idx,
                  ),
              )
            }
            renderInput={(params) => (
              <TextField
                {...params}
                size="small"
                label={t('proxies.page.po0.editor.boundNodes')}
                placeholder={t('proxies.page.po0.editor.boundNodesPlaceholder')}
              />
            )}
          />

          <FormControlLabel
            control={
              <Switch
                size="small"
                checked={alwaysKeepAlive}
                onChange={(_, checked) => setAlwaysKeepAlive(checked)}
              />
            }
            label={t('proxies.page.po0.editor.alwaysKeepAlive')}
          />

          <FormControlLabel
            control={
              <Switch
                size="small"
                checked={enabled}
                onChange={(_, checked) => setEnabled(checked)}
              />
            }
            label={t('proxies.page.po0.editor.enabled')}
          />

          <Typography variant="caption" color="text.secondary">
            {t('proxies.page.po0.editor.hint')}
          </Typography>
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} variant="outlined" disabled={saving}>
          {t('shared.actions.cancel')}
        </Button>
        <Button onClick={handleSave} variant="contained" loading={saving}>
          {t('shared.actions.save')}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

interface Po0WhitelistDialogProps {
  onClose: () => void
}

const Po0WhitelistDialog = ({ onClose }: Po0WhitelistDialogProps) => {
  const { t } = useTranslation()
  const { po0State } = usePo0State()
  const { proxyView } = useProxiesData(true)

  const config = po0State?.config
  const entries = config?.entries ?? []
  const statusMap = useMemo(() => {
    const map = new Map<string, Po0EntryStatus>()
    for (const item of po0State?.statuses ?? []) {
      map.set(item.uid, item)
    }
    return map
  }, [po0State])

  const availableNodes = useMemo(() => {
    if (!proxyView) return []
    const set = new Set<string>()
    for (const record of Object.values(proxyView.records)) {
      if (record.name && !BUILTIN_NODES.has(record.name)) {
        set.add(record.name)
      }
    }
    return [...set].sort((a, b) => a.localeCompare(b))
  }, [proxyView])

  const [intervalDraft, setIntervalDraft] = useState<string | null>(null)
  const [busyUid, setBusyUid] = useState<string | null>(null)
  const [confirmingAll, setConfirmingAll] = useState(false)
  const [editorTarget, setEditorTarget] = useState<
    { mode: 'add' } | { mode: 'edit'; entry: Po0Entry } | null
  >(null)

  const autoConfirmEnabled = config?.auto_confirm_enabled ?? true
  const savedInterval = config?.confirm_interval_seconds ?? 60
  const displayedInterval = intervalDraft ?? String(savedInterval)

  const handleToggleAutoConfirm = useLockFn(async (checked: boolean) => {
    try {
      await mutate(() => updatePo0Settings(checked, savedInterval), {
        id: 'update-po0-settings',
        errorNotice: false,
        revalidate: [po0StateQueryKey],
      })
    } catch (err) {
      showNotice.error(err)
    }
  })

  const handleSaveInterval = useLockFn(async () => {
    const parsed = Number.parseInt(displayedInterval, 10)
    if (!Number.isFinite(parsed) || parsed < 15 || parsed > 3600) {
      showNotice.error('proxies.page.po0.notifications.invalidInterval')
      return
    }
    try {
      await mutate(() => updatePo0Settings(autoConfirmEnabled, parsed), {
        id: 'update-po0-settings',
        errorNotice: false,
        revalidate: [po0StateQueryKey],
      })
      setIntervalDraft(null)
      showNotice.success('proxies.page.po0.notifications.settingsSaved')
    } catch (err) {
      showNotice.error(err)
    }
  })

  const handleConfirmAll = useLockFn(async () => {
    setConfirmingAll(true)
    try {
      await mutate(() => confirmActivePo0Entries(), {
        id: 'confirm-active-po0',
        errorNotice: false,
        revalidate: [po0StateQueryKey],
      })
      showNotice.success('proxies.page.po0.notifications.confirmedAll')
    } catch (err) {
      showNotice.error(err)
    } finally {
      setConfirmingAll(false)
    }
  })

  const handleToggleEntryEnabled = useLockFn(
    async (entry: Po0Entry, checked: boolean) => {
      try {
        await mutate(
          () =>
            upsertPo0Entry({
              uid: entry.uid,
              name: entry.name,
              endpoint: entry.endpoint,
              slot: entry.slot,
              bound_nodes: entry.bound_nodes,
              always_keep_alive: entry.always_keep_alive,
              enabled: checked,
            }),
          {
            id: `toggle-po0:${entry.uid}`,
            errorNotice: false,
            revalidate: [po0StateQueryKey],
          },
        )
      } catch (err) {
        showNotice.error(err)
      }
    },
  )

  const handleCheckEntry = useLockFn(async (entry: Po0Entry) => {
    setBusyUid(entry.uid)
    try {
      const result = await mutate(() => checkPo0Entry(entry.uid), {
        id: `check-po0:${entry.uid}`,
        errorNotice: false,
        revalidate: [po0StateQueryKey],
      })
      if (result.ok && result.value) {
        if (result.value.last_error) {
          showNotice.error(result.value.last_error)
        } else if (result.value.whitelisted) {
          showNotice.success('proxies.page.po0.notifications.whitelisted', {
            ip: result.value.current_ip ?? '-',
          })
        } else {
          showNotice.info('proxies.page.po0.notifications.notWhitelisted')
        }
      }
    } catch (err) {
      showNotice.error(err)
    } finally {
      setBusyUid(null)
    }
  })

  const handleWhitelistEntry = useLockFn(async (entry: Po0Entry) => {
    setBusyUid(entry.uid)
    try {
      const result = await mutate(() => whitelistPo0Entry(entry.uid, true), {
        id: `whitelist-po0:${entry.uid}`,
        errorNotice: false,
        revalidate: [po0StateQueryKey],
      })
      if (result.ok && result.value) {
        if (result.value.last_error) {
          showNotice.error(result.value.last_error)
        } else {
          showNotice.success('proxies.page.po0.notifications.whitelisted', {
            ip: result.value.current_ip ?? '-',
          })
        }
      }
    } catch (err) {
      showNotice.error(err)
    } finally {
      setBusyUid(null)
    }
  })

  const handleDeleteEntry = useLockFn(async (entry: Po0Entry) => {
    try {
      await mutate(() => deletePo0Entry(entry.uid), {
        id: `delete-po0:${entry.uid}`,
        errorNotice: false,
        revalidate: [po0StateQueryKey],
      })
      showNotice.success('proxies.page.po0.notifications.deleted')
    } catch (err) {
      showNotice.error(err)
    }
  })

  return (
    <>
      <Dialog open={true} onClose={onClose} maxWidth="md" fullWidth>
        <DialogTitle>
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 1,
            }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <ShieldOutlined color="primary" />
              <Typography variant="h6">
                {t('proxies.page.po0.title')}
              </Typography>
            </Box>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <Button
                variant="outlined"
                size="small"
                startIcon={<RefreshRounded />}
                loading={confirmingAll}
                disabled={entries.length === 0}
                onClick={handleConfirmAll}
              >
                {t('proxies.page.po0.actions.confirmNow')}
              </Button>
              <Button
                variant="contained"
                size="small"
                startIcon={<AddRounded />}
                onClick={() => setEditorTarget({ mode: 'add' })}
              >
                {t('proxies.page.po0.actions.add')}
              </Button>
            </Box>
          </Box>
        </DialogTitle>

        <DialogContent sx={{ pt: 1 }}>
          <Box
            sx={({ palette }) => ({
              p: 1.5,
              mb: 1.5,
              borderRadius: 2,
              border: '1px solid',
              borderColor: alpha(palette.divider, 0.8),
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 1.5,
              flexWrap: 'wrap',
            })}
          >
            <FormControlLabel
              sx={{ m: 0 }}
              control={
                <Switch
                  size="small"
                  checked={autoConfirmEnabled}
                  onChange={(_, checked) =>
                    void handleToggleAutoConfirm(checked)
                  }
                />
              }
              label={t('proxies.page.po0.settings.autoConfirm')}
            />
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <TextField
                size="small"
                type="number"
                label={t('proxies.page.po0.settings.interval')}
                value={displayedInterval}
                onChange={(e) => setIntervalDraft(e.target.value)}
                slotProps={{ htmlInput: { min: 15, max: 3600 } }}
                sx={{ width: 150 }}
              />
              <Button
                size="small"
                variant="outlined"
                disabled={displayedInterval === String(savedInterval)}
                onClick={handleSaveInterval}
              >
                {t('shared.actions.save')}
              </Button>
            </Box>
          </Box>

          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ display: 'block', mb: 1.5 }}
          >
            {t('proxies.page.po0.description')}
          </Typography>

          <Divider sx={{ mb: 1.5 }} />

          {entries.length === 0 ? (
            <Typography
              variant="body2"
              color="text.secondary"
              sx={{ py: 4, textAlign: 'center' }}
            >
              {t('proxies.page.po0.empty')}
            </Typography>
          ) : (
            <Stack spacing={1.25}>
              {entries.map((entry) => {
                const status = statusMap.get(entry.uid)
                const isBusy = busyUid === entry.uid

                return (
                  <Box
                    key={entry.uid}
                    sx={({ palette }) => ({
                      p: 1.5,
                      borderRadius: 2,
                      border: '1px solid',
                      borderColor:
                        status?.whitelisted === true
                          ? alpha(palette.success.main, 0.5)
                          : status?.last_error
                            ? alpha(palette.error.main, 0.5)
                            : alpha(palette.divider, 0.9),
                      backgroundColor:
                        palette.mode === 'light' ? '#ffffff' : '#24252f',
                      opacity: entry.enabled ? 1 : 0.65,
                    })}
                  >
                    <Box
                      sx={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 1,
                        flexWrap: 'wrap',
                        mb: 0.75,
                      }}
                    >
                      <Box
                        sx={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 0.75,
                          flexWrap: 'wrap',
                        }}
                      >
                        <Typography
                          variant="subtitle2"
                          sx={{ fontWeight: 700 }}
                        >
                          {entry.name}
                        </Typography>
                        <Chip
                          size="small"
                          variant="outlined"
                          color={entry.slot != null ? 'primary' : 'default'}
                          label={
                            entry.slot != null
                              ? t('proxies.page.po0.badges.fixedSlot', {
                                  slot: entry.slot,
                                })
                              : t('proxies.page.po0.badges.dynamicSlot')
                          }
                          sx={{ height: 20, fontSize: 11 }}
                        />
                        {entry.always_keep_alive && (
                          <Chip
                            size="small"
                            color="info"
                            variant="outlined"
                            label={t('proxies.page.po0.badges.keepAlive')}
                            sx={{ height: 20, fontSize: 11 }}
                          />
                        )}
                        <Typography variant="caption" color="text.secondary">
                          {maskEndpoint(entry.endpoint)}
                        </Typography>
                      </Box>

                      <Box
                        sx={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 0.25,
                        }}
                      >
                        <Switch
                          size="small"
                          checked={entry.enabled}
                          onChange={(_, checked) =>
                            void handleToggleEntryEnabled(entry, checked)
                          }
                        />
                        <IconButton
                          size="small"
                          disabled={isBusy}
                          title={t('proxies.page.po0.actions.checkStatus')}
                          onClick={() => void handleCheckEntry(entry)}
                        >
                          {isBusy ? (
                            <CircularProgress size={16} />
                          ) : (
                            <VisibilityOutlined fontSize="small" />
                          )}
                        </IconButton>
                        <IconButton
                          size="small"
                          color="primary"
                          disabled={isBusy}
                          title={t('proxies.page.po0.actions.whitelistNow')}
                          onClick={() => void handleWhitelistEntry(entry)}
                        >
                          <VerifiedUserOutlined fontSize="small" />
                        </IconButton>
                        <IconButton
                          size="small"
                          title={t('shared.actions.edit')}
                          onClick={() =>
                            setEditorTarget({ mode: 'edit', entry })
                          }
                        >
                          <EditOutlined fontSize="small" />
                        </IconButton>
                        <IconButton
                          size="small"
                          color="error"
                          title={t('shared.actions.delete')}
                          onClick={() => void handleDeleteEntry(entry)}
                        >
                          <DeleteOutlineRounded fontSize="small" />
                        </IconButton>
                      </Box>
                    </Box>

                    <Box
                      sx={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 0.5,
                        flexWrap: 'wrap',
                        mb: 0.75,
                      }}
                    >
                      <Typography variant="caption" color="text.secondary">
                        {t('proxies.page.po0.labels.boundNodes')}:
                      </Typography>
                      {entry.bound_nodes.length > 0 ? (
                        entry.bound_nodes.map((node) => (
                          <Chip
                            key={node}
                            size="small"
                            label={node}
                            sx={{ height: 20, fontSize: 11 }}
                          />
                        ))
                      ) : (
                        <Typography variant="caption" color="text.disabled">
                          {t('proxies.page.po0.labels.noBoundNodes')}
                        </Typography>
                      )}
                    </Box>

                    <Box
                      sx={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 1,
                        flexWrap: 'wrap',
                      }}
                    >
                      {status?.whitelisted === true ? (
                        <Chip
                          size="small"
                          color="success"
                          icon={<CheckCircleOutlineRounded />}
                          label={t('proxies.page.po0.status.whitelisted')}
                          sx={{ height: 22, fontSize: 11 }}
                        />
                      ) : status?.last_error ? (
                        <Chip
                          size="small"
                          color="error"
                          icon={<ErrorOutlineRounded />}
                          label={status.last_error}
                          sx={{ height: 22, fontSize: 11, maxWidth: '100%' }}
                        />
                      ) : status?.whitelisted === false ? (
                        <Chip
                          size="small"
                          color="warning"
                          label={t('proxies.page.po0.status.notWhitelisted')}
                          sx={{ height: 22, fontSize: 11 }}
                        />
                      ) : (
                        <Typography variant="caption" color="text.secondary">
                          {t('proxies.page.po0.status.unchecked')}
                        </Typography>
                      )}

                      {status?.current_ip && (
                        <Typography variant="caption" color="text.secondary">
                          IP: {status.current_ip}
                        </Typography>
                      )}
                      {status?.used_slots != null && status.limit != null && (
                        <Typography variant="caption" color="text.secondary">
                          {t('proxies.page.po0.labels.slotsUsage', {
                            used: status.used_slots,
                            limit: status.limit,
                          })}
                        </Typography>
                      )}
                      {status?.last_checked_at != null && (
                        <Typography variant="caption" color="text.secondary">
                          {dayjs.unix(status.last_checked_at).fromNow()}
                        </Typography>
                      )}
                    </Box>
                  </Box>
                )
              })}
            </Stack>
          )}
        </DialogContent>

        <DialogActions>
          <Button onClick={onClose} variant="outlined">
            {t('shared.actions.close')}
          </Button>
        </DialogActions>
      </Dialog>

      {editorTarget && (
        <Po0EntryEditorDialog
          initial={editorTarget.mode === 'edit' ? editorTarget.entry : null}
          availableNodes={availableNodes}
          onClose={() => setEditorTarget(null)}
        />
      )}
    </>
  )
}

export const Po0WhitelistButton = () => {
  const { t } = useTranslation()
  const { po0State } = usePo0State()
  const [open, setOpen] = useState(false)

  const enabledCount = (po0State?.config.entries ?? []).filter(
    (entry) => entry.enabled,
  ).length

  return (
    <>
      <Button
        size="small"
        variant="outlined"
        startIcon={<ShieldOutlined fontSize="small" />}
        onClick={() => setOpen(true)}
      >
        {enabledCount > 0
          ? `${t('proxies.page.po0.button')} (${enabledCount})`
          : t('proxies.page.po0.button')}
      </Button>
      {open && <Po0WhitelistDialog onClose={() => setOpen(false)} />}
    </>
  )
}
