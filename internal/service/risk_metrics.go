package service

import "github.com/prometheus/client_golang/prometheus/promauto"
import "github.com/prometheus/client_golang/prometheus"

var (
	riskEvaluationsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "keygate_risk_evaluations_total",
			Help: "Risk center rule evaluations by final decision",
		},
		[]string{"decision"},
	)
	riskEvaluationDuration = promauto.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "keygate_risk_evaluation_duration_seconds",
			Help:    "Risk center evaluation duration",
			Buckets: prometheus.DefBuckets,
		},
	)
	riskEngineErrors = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "keygate_risk_engine_errors_total",
			Help: "Risk center evaluations that failed open",
		},
	)
	riskEventsCreated = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "keygate_risk_events_created_total",
			Help: "Risk events created",
		},
		[]string{"severity", "category"},
	)
)
