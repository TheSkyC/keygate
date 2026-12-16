import { useState } from "react"
import { ProductSelect } from "@/components/product-select"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useAuth } from "@/hooks/use-auth"
import { useI18n } from "@/i18n"
import { riskCapabilities } from "@/lib/risk-access"
import { RiskCasesTab } from "./cases"
import { RiskEmergencyTab } from "./emergency"
import { RiskEventsTab } from "./events"
import { RiskGuardrailsTab } from "./guardrails"
import { RiskNetworkTab } from "./network"
import { RiskOverviewTab } from "./overview"
import { RiskPoliciesTab } from "./policies"
import { RiskProfilesTab } from "./profiles"

export default function RiskCenterPage() {
  const { t } = useI18n()
  const { user } = useAuth()
  const caps = riskCapabilities(user)
  const [productId, setProductId] = useState("")
  const [tab, setTab] = useState("overview")

  const visibleTabs = [
    { value: "overview", label: t("risk.tab.overview") },
    { value: "events", label: t("risk.tab.events") },
    ...(caps.canReadEvidence
      ? [
          { value: "cases", label: t("risk.tab.cases") },
          { value: "profiles", label: t("risk.tab.profiles") },
        ]
      : []),
    ...(caps.canManagePolicy
      ? [
          { value: "policies", label: t("risk.tab.policies") },
          { value: "guardrails", label: t("risk.tab.guardrails") },
          { value: "network", label: t("risk.tab.network") },
        ]
      : []),
    ...(caps.systemAdmin ? [{ value: "emergency", label: t("risk.tab.emergency") }] : []),
  ]

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t("risk.title")}</h1>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("risk.subtitle")}</p>
        </div>
        <ProductSelect
          value={productId}
          onChange={setProductId}
          allLabel={t("risk.allProducts")}
          placeholder={t("risk.productFilter")}
        />
      </div>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="h-auto flex-wrap justify-start">
          {visibleTabs.map((item) => (
            <TabsTrigger key={item.value} value={item.value}>
              {item.label}
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value="overview" className="mt-4">
          <RiskOverviewTab productId={productId} />
        </TabsContent>
        <TabsContent value="events" className="mt-4">
          <RiskEventsTab productId={productId} />
        </TabsContent>
        {caps.canReadEvidence && (
          <>
            <TabsContent value="cases" className="mt-4">
              <RiskCasesTab productId={productId} />
            </TabsContent>
            <TabsContent value="profiles" className="mt-4">
              <RiskProfilesTab productId={productId} />
            </TabsContent>
          </>
        )}
        {caps.canManagePolicy && (
          <>
            <TabsContent value="policies" className="mt-4">
              <RiskPoliciesTab productId={productId} />
            </TabsContent>
            <TabsContent value="guardrails" className="mt-4">
              <RiskGuardrailsTab productId={productId} />
            </TabsContent>
            <TabsContent value="network" className="mt-4">
              <RiskNetworkTab productId={productId} />
            </TabsContent>
          </>
        )}
        {caps.systemAdmin && (
          <TabsContent value="emergency" className="mt-4">
            <RiskEmergencyTab />
          </TabsContent>
        )}
      </Tabs>
    </div>
  )
}
