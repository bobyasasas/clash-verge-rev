import {
  AddRounded,
  CheckCircleRounded,
  CodeRounded,
  ContentCopyRounded,
  DeleteOutlineRounded,
  EditNoteRounded,
  RefreshRounded,
  TuneRounded,
  UploadFileRounded,
} from '@mui/icons-material'
import {
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  FormControlLabel,
  IconButton,
  MenuItem,
  Select,
  Stack,
  Switch,
  Tab,
  Tabs,
  TextField,
  Typography,
  alpha,
} from '@mui/material'
import { useLockFn } from 'ahooks'
import dayjs from 'dayjs'
import { useCallback, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { EditorViewer } from '@/components/profile/editor-viewer'
import { useEditorDocument } from '@/hooks/use-editor-document'
import {
  ruleProfilesQueryKey,
  useRuleProfiles,
} from '@/hooks/use-rule-profiles'
import {
  type RuleProfileInfo,
  createRuleProfile,
  deleteRuleProfile,
  importRuleProfile,
  readRuleProfileContent,
  saveRuleProfileContent,
  selectRuleProfile,
  updateRuleProfile,
} from '@/services/cmds'
import { mutate } from '@/services/mutate'
import { showNotice } from '@/services/notice-service'
import { isValidUrl } from '@/utils/network'

const FOLLOW_VALUE = '__follow__'

interface RuleYamlEditorProps {
  item: RuleProfileInfo
  onClose: () => void
  onSaved: () => void
}

const RuleYamlEditor = ({ item, onClose, onSaved }: RuleYamlEditorProps) => {
  const { t } = useTranslation()
  const loadDocument = useCallback(
    () => readRuleProfileContent(item.uid),
    [item.uid],
  )
  const document = useEditorDocument({
    open: true,
    load: loadDocument,
  })

  const handleSave = useLockFn(async () => {
    const content = document.value
    const result = await mutate(
      () => saveRuleProfileContent(item.uid, content),
      {
        id: `save-rule-profile:${item.uid}`,
        errorNotice: false,
        revalidate: [ruleProfilesQueryKey],
      },
    )
    if (!(result.ok && result.value === true)) {
      await document.reload()
      return
    }
    document.markSaved(content)
    showNotice.success('rules.profiles.notifications.saved')
    onSaved()
  })

  return (
    <EditorViewer
      open={true}
      title={item.name}
      value={document.value}
      language="yaml"
      path={`rule-profile:${item.uid}.yaml`}
      readOnly={item.readonly}
      loading={document.loading}
      dirty={document.dirty}
      onChange={item.readonly ? undefined : document.setValue}
      onSave={item.readonly ? undefined : handleSave}
      onClose={onClose}
      description={
        <Typography variant="caption" color="text.secondary">
          {t('rules.profiles.importModal.hint')}
        </Typography>
      }
    />
  )
}

interface RuleProfileImportDialogProps {
  onClose: () => void
  onImported: () => void
}

const RuleProfileImportDialog = ({
  onClose,
  onImported,
}: RuleProfileImportDialogProps) => {
  const { t } = useTranslation()
  const [tab, setTab] = useState<'remote' | 'local'>('remote')
  const [url, setUrl] = useState('')
  const [name, setName] = useState('')
  const [desc, setDesc] = useState('')
  const [content, setContent] = useState('')
  const [useClashProxy, setUseClashProxy] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  const handleFileChange = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = (e) => {
      const text = typeof e.target?.result === 'string' ? e.target.result : ''
      setContent(text)
      if (!name.trim()) {
        setName(file.name.replace(/\.(ya?ml)$/i, ''))
      }
    }
    reader.readAsText(file)
    event.target.value = ''
  }

  const handleSubmit = useLockFn(async () => {
    setSubmitting(true)
    try {
      if (tab === 'remote') {
        const trimmedUrl = url.trim()
        if (!isValidUrl(trimmedUrl)) {
          showNotice.error('rules.profiles.notifications.invalidUrl')
          return
        }
        try {
          await mutate(
            () =>
              importRuleProfile(trimmedUrl, {
                name: name.trim() || null,
                desc: desc.trim() || null,
                useClashProxy,
              }),
            {
              id: 'import-rule-profile',
              errorNotice: false,
              revalidate: [ruleProfilesQueryKey],
            },
          )
        } catch (err) {
          if (useClashProxy) throw err
          await mutate(
            () =>
              importRuleProfile(trimmedUrl, {
                name: name.trim() || null,
                desc: desc.trim() || null,
                useClashProxy: true,
              }),
            {
              id: 'import-rule-profile',
              errorNotice: false,
              revalidate: [ruleProfilesQueryKey],
            },
          )
        }
      } else {
        if (!name.trim() || !content.trim()) {
          showNotice.error(
            'rules.profiles.notifications.nameAndContentRequired',
          )
          return
        }
        await mutate(
          () => createRuleProfile(name.trim(), content, desc.trim() || null),
          {
            id: 'create-rule-profile',
            errorNotice: false,
            revalidate: [ruleProfilesQueryKey],
          },
        )
      }

      showNotice.success('rules.profiles.notifications.imported')
      onImported()
      onClose()
    } catch (err) {
      showNotice.error(err)
    } finally {
      setSubmitting(false)
    }
  })

  return (
    <Dialog open={true} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('rules.profiles.importModal.title')}</DialogTitle>
      <DialogContent sx={{ pt: 1 }}>
        <Tabs
          value={tab}
          onChange={(_, next: 'remote' | 'local') => setTab(next)}
          sx={{ mb: 2 }}
        >
          <Tab
            value="remote"
            label={t('rules.profiles.importModal.tabs.remote')}
          />
          <Tab
            value="local"
            label={t('rules.profiles.importModal.tabs.local')}
          />
        </Tabs>

        <Stack spacing={1.5}>
          {tab === 'remote' ? (
            <>
              <TextField
                label={t('rules.profiles.importModal.url')}
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                size="small"
                fullWidth
                autoFocus
              />
              <TextField
                label={t('rules.profiles.importModal.name')}
                value={name}
                onChange={(e) => setName(e.target.value)}
                size="small"
                fullWidth
              />
              <TextField
                label={t('rules.profiles.importModal.desc')}
                value={desc}
                onChange={(e) => setDesc(e.target.value)}
                size="small"
                fullWidth
              />
              <FormControlLabel
                control={
                  <Switch
                    size="small"
                    checked={useClashProxy}
                    onChange={(_, checked) => setUseClashProxy(checked)}
                  />
                }
                label={t('rules.profiles.importModal.useClashProxy')}
              />
            </>
          ) : (
            <>
              <TextField
                label={t('rules.profiles.importModal.nameRequired')}
                value={name}
                onChange={(e) => setName(e.target.value)}
                size="small"
                fullWidth
                autoFocus
              />
              <TextField
                label={t('rules.profiles.importModal.desc')}
                value={desc}
                onChange={(e) => setDesc(e.target.value)}
                size="small"
                fullWidth
              />
              <Box>
                <Button
                  variant="outlined"
                  size="small"
                  startIcon={<UploadFileRounded />}
                  onClick={() => fileInputRef.current?.click()}
                >
                  {t('rules.profiles.importModal.chooseFile')}
                </Button>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".yaml,.yml"
                  style={{ display: 'none' }}
                  onChange={handleFileChange}
                />
              </Box>
              <TextField
                label={t('rules.profiles.importModal.yamlContent')}
                value={content}
                onChange={(e) => setContent(e.target.value)}
                size="small"
                fullWidth
                multiline
                minRows={7}
                maxRows={14}
                slotProps={{
                  htmlInput: {
                    style: { fontFamily: 'monospace', fontSize: 12 },
                  },
                }}
              />
            </>
          )}
          <Typography variant="caption" color="text.secondary">
            {t('rules.profiles.importModal.hint')}
          </Typography>
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} variant="outlined" disabled={submitting}>
          {t('shared.actions.cancel')}
        </Button>
        <Button onClick={handleSubmit} variant="contained" loading={submitting}>
          {t('shared.actions.save')}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

interface RuleProfileManagerDialogProps {
  onClose: () => void
  onApplied?: () => void
}

const RuleProfileManagerDialog = ({
  onClose,
  onApplied,
}: RuleProfileManagerDialogProps) => {
  const { t } = useTranslation()
  const { ruleProfiles, mutateRuleProfiles } = useRuleProfiles()
  const [switchingUid, setSwitchingUid] = useState<string | null>(null)
  const [updatingUid, setUpdatingUid] = useState<string | null>(null)
  const [importOpen, setImportOpen] = useState(false)
  const [editingItem, setEditingItem] = useState<RuleProfileInfo | null>(null)

  const currentUid = ruleProfiles?.current ?? null
  const builtinItems = useMemo(
    () => (ruleProfiles?.items ?? []).filter((item) => item.readonly),
    [ruleProfiles],
  )
  const customItems = useMemo(
    () => (ruleProfiles?.items ?? []).filter((item) => !item.readonly),
    [ruleProfiles],
  )

  const handleSelect = useLockFn(async (uid: string | null, label: string) => {
    if (uid === currentUid) return
    setSwitchingUid(uid ?? FOLLOW_VALUE)
    try {
      const result = await mutate(() => selectRuleProfile(uid), {
        id: 'select-rule-profile',
        errorNotice: false,
        revalidate: [ruleProfilesQueryKey],
      })
      if (result.ok && result.value === true) {
        showNotice.success('rules.profiles.notifications.switched', {
          name: label,
        })
        onApplied?.()
      }
    } catch (err) {
      showNotice.error(err)
    } finally {
      setSwitchingUid(null)
    }
  })

  const handleDuplicate = useLockFn(async (item: RuleProfileInfo) => {
    try {
      const content = await readRuleProfileContent(item.uid)
      const copyName = `${item.name} (Copy)`
      await mutate(() => createRuleProfile(copyName, content, item.desc), {
        id: `duplicate-rule-profile:${item.uid}`,
        errorNotice: false,
        revalidate: [ruleProfilesQueryKey],
      })
      showNotice.success('rules.profiles.notifications.duplicated', {
        name: copyName,
      })
    } catch (err) {
      showNotice.error(err)
    }
  })

  const handleUpdateRemote = useLockFn(async (item: RuleProfileInfo) => {
    setUpdatingUid(item.uid)
    try {
      try {
        await mutate(() => updateRuleProfile(item.uid, false), {
          id: `update-rule-profile:${item.uid}`,
          errorNotice: false,
          revalidate: [ruleProfilesQueryKey],
        })
      } catch {
        await mutate(() => updateRuleProfile(item.uid, true), {
          id: `update-rule-profile:${item.uid}`,
          errorNotice: false,
          revalidate: [ruleProfilesQueryKey],
        })
      }
      showNotice.success('rules.profiles.notifications.updated')
      if (item.uid === currentUid) {
        onApplied?.()
      }
    } catch (err) {
      showNotice.error(err)
    } finally {
      setUpdatingUid(null)
    }
  })

  const handleDelete = useLockFn(async (item: RuleProfileInfo) => {
    try {
      const result = await mutate(() => deleteRuleProfile(item.uid), {
        id: `delete-rule-profile:${item.uid}`,
        errorNotice: false,
        revalidate: [ruleProfilesQueryKey],
      })
      if (result.ok && result.value === true) {
        showNotice.success('rules.profiles.notifications.deleted')
        if (item.uid === currentUid) {
          onApplied?.()
        }
      }
    } catch (err) {
      showNotice.error(err)
    }
  })

  const renderCard = (item: RuleProfileInfo) => {
    const isActive = currentUid === item.uid
    const isSwitching = switchingUid === item.uid
    const isUpdating = updatingUid === item.uid

    return (
      <Box
        key={item.uid}
        onClick={() => void handleSelect(item.uid, item.name)}
        sx={({ palette }) => ({
          p: 1.5,
          borderRadius: 2,
          cursor: 'pointer',
          border: '1px solid',
          borderColor: isActive
            ? palette.primary.main
            : alpha(palette.divider, 0.9),
          backgroundColor: isActive
            ? alpha(
                palette.primary.main,
                palette.mode === 'light' ? 0.08 : 0.16,
              )
            : palette.mode === 'light'
              ? '#ffffff'
              : '#24252f',
          transition: 'border-color 0.15s, background-color 0.15s',
          '&:hover': {
            borderColor: palette.primary.main,
          },
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'space-between',
          gap: 1,
        })}
      >
        <Box>
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 1,
              mb: 0.5,
            }}
          >
            <Box
              sx={{
                display: 'flex',
                alignItems: 'center',
                gap: 0.75,
                minWidth: 0,
              }}
            >
              {isSwitching ? (
                <CircularProgress size={16} />
              ) : isActive ? (
                <CheckCircleRounded fontSize="small" color="primary" />
              ) : null}
              <Typography variant="subtitle2" sx={{ fontWeight: 700 }} noWrap>
                {item.name}
              </Typography>
            </Box>
            {isActive && (
              <Chip
                size="small"
                color="primary"
                label={t('rules.profiles.active')}
                sx={{ height: 20, fontSize: 11 }}
              />
            )}
          </Box>

          {item.desc && (
            <Typography
              variant="body2"
              color="text.secondary"
              sx={{ fontSize: 12, lineHeight: 1.4 }}
            >
              {item.desc}
            </Typography>
          )}
        </Box>

        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 1,
            flexWrap: 'wrap',
          }}
        >
          <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
            {item.tags.map((tag) => (
              <Chip
                key={tag}
                label={tag}
                size="small"
                variant="outlined"
                sx={{ height: 19, fontSize: 10 }}
              />
            ))}
            {item.updated != null && (
              <Typography
                variant="caption"
                color="text.secondary"
                sx={{ alignSelf: 'center', ml: 0.5 }}
              >
                {dayjs.unix(item.updated).fromNow()}
              </Typography>
            )}
          </Box>

          <Box
            sx={{ display: 'flex', alignItems: 'center', gap: 0.25 }}
            onClick={(e) => e.stopPropagation()}
          >
            {item.readonly ? (
              <>
                <IconButton
                  size="small"
                  title={t('rules.profiles.actions.viewYaml')}
                  onClick={() => setEditingItem(item)}
                >
                  <CodeRounded fontSize="small" />
                </IconButton>
                <IconButton
                  size="small"
                  title={t('rules.profiles.actions.duplicate')}
                  onClick={() => void handleDuplicate(item)}
                >
                  <ContentCopyRounded fontSize="small" />
                </IconButton>
              </>
            ) : (
              <>
                {item.source === 'remote' && (
                  <IconButton
                    size="small"
                    title={t('rules.profiles.actions.update')}
                    disabled={isUpdating}
                    onClick={() => void handleUpdateRemote(item)}
                  >
                    {isUpdating ? (
                      <CircularProgress size={16} />
                    ) : (
                      <RefreshRounded fontSize="small" />
                    )}
                  </IconButton>
                )}
                <IconButton
                  size="small"
                  title={t('rules.profiles.actions.editYaml')}
                  onClick={() => setEditingItem(item)}
                >
                  <EditNoteRounded fontSize="small" />
                </IconButton>
                <IconButton
                  size="small"
                  color="error"
                  title={t('rules.profiles.actions.delete')}
                  onClick={() => void handleDelete(item)}
                >
                  <DeleteOutlineRounded fontSize="small" />
                </IconButton>
              </>
            )}
          </Box>
        </Box>
      </Box>
    )
  }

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
            <Typography variant="h6">{t('rules.profiles.title')}</Typography>
            <Button
              variant="contained"
              size="small"
              startIcon={<AddRounded />}
              onClick={() => setImportOpen(true)}
            >
              {t('rules.profiles.actions.import')}
            </Button>
          </Box>
        </DialogTitle>

        <DialogContent sx={{ pt: 1 }}>
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ display: 'block', mb: 1.5 }}
          >
            {t('rules.profiles.importModal.hint')}
          </Typography>

          <Box
            onClick={() =>
              void handleSelect(null, t('rules.profiles.followProfile'))
            }
            sx={({ palette }) => ({
              p: 1.5,
              mb: 2,
              borderRadius: 2,
              cursor: 'pointer',
              border: '1px solid',
              borderColor:
                currentUid === null
                  ? palette.primary.main
                  : alpha(palette.divider, 0.9),
              backgroundColor:
                currentUid === null
                  ? alpha(
                      palette.primary.main,
                      palette.mode === 'light' ? 0.08 : 0.16,
                    )
                  : palette.mode === 'light'
                    ? '#ffffff'
                    : '#24252f',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 1,
              '&:hover': { borderColor: palette.primary.main },
            })}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              {switchingUid === FOLLOW_VALUE ? (
                <CircularProgress size={16} />
              ) : currentUid === null ? (
                <CheckCircleRounded fontSize="small" color="primary" />
              ) : null}
              <Box>
                <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
                  {t('rules.profiles.followProfile')}
                </Typography>
                <Typography
                  variant="body2"
                  color="text.secondary"
                  sx={{ fontSize: 12 }}
                >
                  {t('rules.profiles.followProfileDesc')}
                </Typography>
              </Box>
            </Box>
            {currentUid === null && (
              <Chip
                size="small"
                color="primary"
                label={t('rules.profiles.active')}
                sx={{ height: 20, fontSize: 11 }}
              />
            )}
          </Box>

          <Typography
            variant="subtitle2"
            color="text.secondary"
            sx={{ mb: 1, fontWeight: 700 }}
          >
            {t('rules.profiles.builtinSection')}
          </Typography>
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' },
              gap: 1.25,
              mb: 2,
            }}
          >
            {builtinItems.map(renderCard)}
          </Box>

          <Divider sx={{ my: 1.5 }} />

          <Typography
            variant="subtitle2"
            color="text.secondary"
            sx={{ mb: 1, fontWeight: 700 }}
          >
            {t('rules.profiles.customSection')}
          </Typography>
          {customItems.length > 0 ? (
            <Box
              sx={{
                display: 'grid',
                gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' },
                gap: 1.25,
              }}
            >
              {customItems.map(renderCard)}
            </Box>
          ) : (
            <Typography
              variant="body2"
              color="text.secondary"
              sx={{ py: 1.5, textAlign: 'center', fontSize: 13 }}
            >
              {t('rules.profiles.emptyCustom')}
            </Typography>
          )}
        </DialogContent>

        <DialogActions>
          <Button onClick={onClose} variant="outlined">
            {t('shared.actions.close')}
          </Button>
        </DialogActions>
      </Dialog>

      {importOpen && (
        <RuleProfileImportDialog
          onClose={() => setImportOpen(false)}
          onImported={() => void mutateRuleProfiles()}
        />
      )}

      {editingItem && (
        <RuleYamlEditor
          item={editingItem}
          onClose={() => setEditingItem(null)}
          onSaved={() => {
            if (editingItem.uid === currentUid) {
              onApplied?.()
            }
          }}
        />
      )}
    </>
  )
}

interface RuleProfileButtonProps {
  onApplied?: () => void
}

export const RuleProfileButton = ({ onApplied }: RuleProfileButtonProps) => {
  const { t } = useTranslation()
  const { activeRuleProfile } = useRuleProfiles()
  const [open, setOpen] = useState(false)

  const activeName =
    activeRuleProfile?.name ?? t('rules.profiles.followProfile')

  return (
    <>
      <Button
        variant="outlined"
        size="small"
        startIcon={<TuneRounded />}
        onClick={() => setOpen(true)}
      >
        {t('rules.profiles.quickLabel')}: {activeName}
      </Button>
      {open && (
        <RuleProfileManagerDialog
          onClose={() => setOpen(false)}
          onApplied={onApplied}
        />
      )}
    </>
  )
}

export const RuleProfileQuickSwitch = () => {
  const { t } = useTranslation()
  const { ruleProfiles } = useRuleProfiles()
  const [open, setOpen] = useState(false)
  const [switching, setSwitching] = useState(false)

  const currentValue = ruleProfiles?.current ?? FOLLOW_VALUE
  const items = ruleProfiles?.items ?? []

  const handleQuickChange = useLockFn(async (value: string) => {
    const uid = value === FOLLOW_VALUE ? null : value
    if (uid === (ruleProfiles?.current ?? null)) return
    setSwitching(true)
    try {
      const label =
        uid === null
          ? t('rules.profiles.followProfile')
          : (items.find((item) => item.uid === uid)?.name ?? uid)
      const result = await mutate(() => selectRuleProfile(uid), {
        id: 'select-rule-profile',
        errorNotice: false,
        revalidate: [ruleProfilesQueryKey],
      })
      if (result.ok && result.value === true) {
        showNotice.success('rules.profiles.notifications.switched', {
          name: label,
        })
      }
    } catch (err) {
      showNotice.error(err)
    } finally {
      setSwitching(false)
    }
  })

  return (
    <>
      <Box
        sx={({ palette }) => ({
          mx: 0.5,
          mt: 0.5,
          mb: 1.25,
          px: 1.5,
          py: 0.75,
          borderRadius: 2,
          border: '1px solid',
          borderColor: alpha(palette.divider, 0.8),
          backgroundColor:
            palette.mode === 'light'
              ? alpha(palette.background.paper, 0.85)
              : alpha(palette.background.paper, 0.45),
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 1,
          flexWrap: 'wrap',
        })}
      >
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            gap: 1,
            minWidth: 0,
            flex: 1,
          }}
        >
          <TuneRounded fontSize="small" color="primary" />
          <Typography variant="body2" sx={{ fontWeight: 600 }} noWrap>
            {t('rules.profiles.quickLabel')}
          </Typography>
          <Select
            size="small"
            value={currentValue}
            disabled={switching}
            onChange={(e) => void handleQuickChange(e.target.value)}
            sx={{
              minWidth: 200,
              maxWidth: 320,
              height: 30,
              fontSize: 13,
              '& .MuiSelect-select': { py: 0.5 },
            }}
          >
            <MenuItem value={FOLLOW_VALUE}>
              {t('rules.profiles.followProfile')}
            </MenuItem>
            {items.map((item) => (
              <MenuItem key={item.uid} value={item.uid}>
                {item.name}
              </MenuItem>
            ))}
          </Select>
          {switching && <CircularProgress size={16} />}
        </Box>

        <Button
          size="small"
          variant="outlined"
          onClick={() => setOpen(true)}
          sx={{ borderRadius: '6px', flexShrink: 0 }}
        >
          {t('rules.profiles.manage')}
        </Button>
      </Box>

      {open && <RuleProfileManagerDialog onClose={() => setOpen(false)} />}
    </>
  )
}
