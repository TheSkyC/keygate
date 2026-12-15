import { useMutation, useQueryClient } from "@tanstack/react-query"
import { AlertTriangle, Trash2 } from "lucide-react"
import { useState } from "react"
import { CopyableId } from "@/components/copyable-id"
import { showToast } from "@/components/toast"
import { Badge } from "@/components/ui/badge"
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
import { useI18n } from "@/i18n"
import { admin, type LicenseCleanupAssessment } from "@/lib/api"
import { formatDate, maskKey, statusColor } from "@/lib/utils"
import { cleanupErrorMessage, cleanupReasonLabel } from "./license-cleanup-utils"

export interface LicenseDeleteTarget {
  id: string
  email: string
  status: string
  valid_until?: string
  created_at: string
  batch_id?: string
  notes?: string
  activation_count?: number
  device_seat_count?: number
  product?: { name?: string } | null
  plan?: { name?: string } | null
  license_key_hint?: string
  license_key_prefix?: string
  cleanup: LicenseCleanupAssessment
}

export function DeleteLicenseDialog({
  license,
  onClose,
  onDeleted,
}: {
  license: LicenseDeleteTarget
  onClose: () => void
  onDeleted: () => void
}) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [reason, setReason] = useState("")
  const [confirmText, setConfirmText] = useState("")

  const deleteMut = useMutation({
    mutationFn: () => admin.deleteLicense(license.id, { reason: reason.trim() || undefined }),
    onSuccess: (result) => {
      qc.invalidateQueries({ queryKey: ["admin"] })
      showToast(t("licenses.deleteSuccess", { key: result.license_key_masked }), "success")
      onDeleted()
    },
    onError: (e: Error) => {
      qc.invalidateQueries({ queryKey: ["admin"] })
      showToast(cleanupErrorMessage(e, t), "error")
    },
  })

  const canConfirm = license.cleanup.deletable && confirmText.trim() === "DELETE" && !deleteMut.isPending

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !deleteMut.isPending) onClose()
      }}
    >
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-destructive">
            <AlertTriangle className="h-5 w-5" />
            {t("licenses.deletePermanentlyTitle")}
          </DialogTitle>
          <DialogDescription>{t("licenses.deletePermanentlyDesc")}</DialogDescription>
        </DialogHeader>

        <DialogBody className="space-y-5">
          <div className="rounded-md border border-destructive/40 bg-destructive/5 p-3 text-sm">
            <p className="font-medium text-destructive">{t("licenses.deleteIrreversible")}</p>
            <p className="mt-1 text-muted-foreground">{t("licenses.deleteOfflineTokenWarning")}</p>
          </div>

          {!license.cleanup.deletable && (
            <p role="alert" className="text-sm text-destructive">
              {t("licenses.deleteUnavailable", {
                reason: cleanupReasonLabel(license.cleanup.reason, t),
              })}
            </p>
          )}

          <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
            <div>
              <dt className="text-muted-foreground">{t("licenses.licenseKey")}</dt>
              <dd className="mt-1">
                <code className="rounded bg-muted px-2 py-1 text-xs">
                  {maskKey(license.license_key_hint, license.license_key_prefix)}
                </code>
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t("common.status")}</dt>
              <dd className="mt-1">
                <Badge className={statusColor(license.status)}>{license.status}</Badge>
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t("common.email")}</dt>
              <dd className="mt-1 break-all font-medium">{license.email || "-"}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t("common.product")}</dt>
              <dd className="mt-1 font-medium">{license.product?.name || "-"}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t("common.plan")}</dt>
              <dd className="mt-1 font-medium">{license.plan?.name || "-"}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t("licenses.batchId")}</dt>
              <dd className="mt-1 break-all font-mono text-xs">{license.batch_id || "-"}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t("licenses.deviceSeatsConsumed")}</dt>
              <dd className="mt-1 font-medium">{license.device_seat_count ?? 0}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t("licenses.activationCount")}</dt>
              <dd className="mt-1 font-medium">{license.activation_count ?? 0}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t("common.created")}</dt>
              <dd className="mt-1">{formatDate(license.created_at)}</dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="text-muted-foreground">ID</dt>
              <dd className="mt-1">
                <CopyableId id={license.id} />
              </dd>
            </div>
            {license.notes && (
              <div className="sm:col-span-2">
                <dt className="text-muted-foreground">{t("licenses.notes")}</dt>
                <dd className="mt-1 break-words">{license.notes}</dd>
              </div>
            )}
          </dl>

          <div className="space-y-1.5">
            <Label htmlFor="license-delete-reason">{t("licenses.deleteReason")}</Label>
            <Input
              id="license-delete-reason"
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              placeholder={t("licenses.deleteReasonPlaceholder")}
              maxLength={500}
              disabled={deleteMut.isPending}
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="license-delete-confirm">{t("licenses.deleteConfirmLabel")}</Label>
            <Input
              id="license-delete-confirm"
              value={confirmText}
              onChange={(event) => setConfirmText(event.target.value)}
              placeholder="DELETE"
              autoComplete="off"
              className="font-mono"
              disabled={deleteMut.isPending}
            />
          </div>
        </DialogBody>

        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={deleteMut.isPending}>
            {t("common.cancel")}
          </Button>
          <Button variant="destructive" onClick={() => deleteMut.mutate()} disabled={!canConfirm}>
            <Trash2 className="mr-2 h-4 w-4" />
            {deleteMut.isPending ? t("common.loading") : t("licenses.deleteConfirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
