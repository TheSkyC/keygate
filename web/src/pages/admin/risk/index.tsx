import { ShieldAlert } from "lucide-react"
import { useState } from "react"
import { ProductSelect } from "@/components/product-select"
import { Card, CardContent } from "@/components/ui/card"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useI18n } from "@/i18n"
import { RiskCasesTab } from "./cases"
import { RiskEventsTab } from "./events"
import { RiskNetworkTab } from "./network"
import { RiskOverviewTab } from "./overview"
import { RiskPoliciesTab } from "./policies"
import { RiskProfilesTab } from "./profiles"

export default function RiskCenterPage() {
  const { t } = useI18n()
  const [productId, setProductId] = useState("")
  const [tab, setTab] = useState("overview")

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="rounded-xl bg-red-100 p-2.5 text-red-700">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-2xl font-semibold tracking-tight">{t("risk.title")}</h1>
            <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("risk.subtitle")}</p>
          </div>
        </div>
        <ProductSelect
          value={productId}
          onChange={setProductId}
          allLabel={t("risk.allProducts")}
          placeholder={t("risk.productFilter")}
        />
      </div>

      <Card className="border-amber-200 bg-amber-50/60 dark:border-amber-900/60 dark:bg-amber-950/20">
        <CardContent className="p-4 text-sm text-muted-foreground">{t("risk.adminBoundaryNotice")}</CardContent>
      </Card>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="h-auto flex-wrap justify-start">
          <TabsTrigger value="overview">{t("risk.tab.overview")}</TabsTrigger>
          <TabsTrigger value="events">{t("risk.tab.events")}</TabsTrigger>
          <TabsTrigger value="cases">{t("risk.tab.cases")}</TabsTrigger>
          <TabsTrigger value="policies">{t("risk.tab.policies")}</TabsTrigger>
          <TabsTrigger value="network">{t("risk.tab.network")}</TabsTrigger>
          <TabsTrigger value="profiles">{t("risk.tab.profiles")}</TabsTrigger>
        </TabsList>
        <TabsContent value="overview" className="mt-4">
          <RiskOverviewTab productId={productId} />
        </TabsContent>
        <TabsContent value="events" className="mt-4">
          <RiskEventsTab productId={productId} />
        </TabsContent>
        <TabsContent value="cases" className="mt-4">
          <RiskCasesTab productId={productId} />
        </TabsContent>
        <TabsContent value="policies" className="mt-4">
          <RiskPoliciesTab productId={productId} />
        </TabsContent>
        <TabsContent value="network" className="mt-4">
          <RiskNetworkTab productId={productId} />
        </TabsContent>
        <TabsContent value="profiles" className="mt-4">
          <RiskProfilesTab productId={productId} />
        </TabsContent>
      </Tabs>
    </div>
  )
}
