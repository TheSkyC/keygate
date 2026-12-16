import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useState } from "react"
import { showToast } from "@/components/toast"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { type TranslationKeys, useI18n } from "@/i18n"
import {
  admin,
  type RiskRestriction,
  type RiskRestrictionAction,
  type RiskRestrictionInput,
  type RiskSubjectType,
} from "@/lib/api"
import { label, RISK_RESTRICTION_ACTIONS, riskErrorText } from "./shared"

function restrictionMutation(
  subjectType: RiskSubjectType,
  subjectId: string,
  productId: string | undefined,
  input: RiskRestrictionInput,
) {
  switch (subjectType) {
    case "license":
      return admin.createLicenseRiskRestriction(subjectId, input)
    case "ip":
      return admin.createRiskIPAction(subjectId, input)
    case "device": {
      let ref = subjectId
      let pid = productId || ""
      const sep = subjectId.indexOf(":")
      if (sep > 0) {
        pid = subjectId.slice(0, sep)
        ref = subjectId.slice(sep + 1)
      }
      return admin.createRiskDeviceAction(ref, { ...input, product_id: pid || undefined })
    }
    default:
      return Promise.reject(new Error("activation restrictions are created from an event or license action"))
  }
}

export function RiskRestrictionDialog({
  open,
  onClose,
  subjectType,
  subjectId,
  productId,
  onCreated,
}: {
  open: boolean
  onClose: () => void
  subjectType: RiskSubjectType
  subjectId: string
  productId?: string
  onCreated?: () => void
}) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [action, setAction] = useState<RiskRestrictionAction>("block_activation")
  const [reason, setReason] = useState("")
  const [minutes, setMinutes] = useState("60")

  const createMut = useMutation({
    mutationFn: () => {
      const duration = Number(minutes)
      if (!Number.isFinite(duration) || duration < 1 || duration > 129600) {
        throw new Error(t("risk.restrictionDurationInvalid"))
      }
      if (!reason.trim()) throw new Error(t("risk.restrictionReasonRequired"))
      return restrictionMutation(subjectType, subjectId, productId, {
        action,
        reason: reason.trim(),
        duration_seconds: Math.round(duration * 60),
      })
    },
    meta: { ownErrors: true },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "risk"] })
      qc.invalidateQueries({ queryKey: ["admin", "license-risk"] })
      qc.invalidateQueries({ queryKey: ["admin", "license"] })
      showToast(t("risk.restrictionCreated"), "success")
      setReason("")
      setMinutes("60")
      onCreated?.()
      onClose()
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  const preset = (next: string) => setMinutes(next)

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>{t("risk.addRestriction")}</DialogTitle>
          <DialogDescription>
            {t("risk.addRestrictionDesc", { subject: label(t, "subject", subjectType), id: subjectId })}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-4">
            <div className="space-y-1.5">
              <Label>{t("risk.action")}</Label>
              <Select value={action} onValueChange={(v) => setAction(v as RiskRestrictionAction)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {RISK_RESTRICTION_ACTIONS.map((value) => (
                    <SelectItem key={value} value={value}>
                      {label(t, "action", value)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">{t("risk.restrictionActionHint")}</p>
            </div>
            <div className="space-y-1.5">
              <Label>{t("risk.durationMinutes")}</Label>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  type="number"
                  min={1}
                  max={129600}
                  value={minutes}
                  onChange={(e) => setMinutes(e.target.value)}
                  className="w-32"
                />
                {[
                  ["60", "risk.duration1h"],
                  ["1440", "risk.duration24h"],
                  ["10080", "risk.duration7d"],
                  ["43200", "risk.duration30d"],
                ].map(([value, key]) => (
                  <Button key={value} type="button" size="sm" variant="outline" onClick={() => preset(value)}>
                    {t(key as TranslationKeys)}
                  </Button>
                ))}
              </div>
              <p className="text-xs text-muted-foreground">{t("risk.durationHint")}</p>
            </div>
            <div className="space-y-1.5">
              <Label>{t("risk.reason")}</Label>
              <Textarea
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                maxLength={500}
                placeholder={t("risk.restrictionReasonPlaceholder")}
              />
            </div>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button onClick={() => createMut.mutate()} disabled={createMut.isPending}>
            {createMut.isPending ? t("risk.saving") : t("risk.applyRestriction")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function RevokeRestrictionDialog({
  restriction,
  onClose,
  licenseId,
  onRevoked,
}: {
  restriction: RiskRestriction | null
  onClose: () => void
  licenseId?: string
  onRevoked?: () => void
}) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [reason, setReason] = useState("")

  const revokeMut = useMutation({
    mutationFn: () => {
      if (!restriction) throw new Error(t("risk.restrictionMissing"))
      if (!reason.trim()) throw new Error(t("risk.revokeReasonRequired"))
      if (licenseId) return admin.revokeLicenseRiskRestriction(licenseId, restriction.id, reason.trim())
      return admin.revokeRiskRestriction(restriction.id, reason.trim())
    },
    meta: { ownErrors: true },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "risk"] })
      qc.invalidateQueries({ queryKey: ["admin", "license-risk"] })
      qc.invalidateQueries({ queryKey: ["admin", "license"] })
      showToast(t("risk.restrictionRevoked"), "success")
      setReason("")
      onRevoked?.()
      onClose()
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  if (!restriction) return null

  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("risk.revokeRestriction")}</DialogTitle>
          <DialogDescription>
            {t("risk.revokeRestrictionDesc", {
              action: label(t, "action", restriction.action),
              subject: restriction.subject_id,
            })}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-1.5">
            <Label>{t("risk.reason")}</Label>
            <Textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              maxLength={500}
              placeholder={t("risk.revokeReasonPlaceholder")}
            />
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button variant="destructive" onClick={() => revokeMut.mutate()} disabled={revokeMut.isPending}>
            {revokeMut.isPending ? t("risk.saving") : t("risk.revoke")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
