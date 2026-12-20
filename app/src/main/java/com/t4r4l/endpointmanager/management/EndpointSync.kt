package com.t4r4l.endpointmanager.management

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.util.Log

class EndpointSync : JobService() {
    private val active = mutableSetOf<JobParameters>()

    override fun onStartJob(params: JobParameters): Boolean {
        active.add(params)
        EndpointClient.executor.execute {
            val result = runCatching { EndpointClient(applicationContext).sync() }
            val success = result.getOrElse {
                Log.e(TAG, "Endpoint job could not start: ${it.javaClass.simpleName}: ${it.message?.take(180)}")
                false
            }
            mainExecutorCompat {
                if (active.remove(params)) jobFinished(params, !success)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        active.remove(params)
        return true
    }

    private fun mainExecutorCompat(block: () -> Unit) {
        android.os.Handler(mainLooper).post { block() }
    }

    companion object {
        private const val TAG = "T4r4LEndpoint"
        private const val PERIODIC = 24021
        private const val IMMEDIATE = 24022

        fun schedule(context: Context) {
            val jobs = context.getSystemService(JobScheduler::class.java)
            val service = ComponentName(context, EndpointSync::class.java)
            if (jobs.allPendingJobs.none { it.id == PERIODIC })
                jobs.schedule(JobInfo.Builder(PERIODIC, service).setPersisted(true)
                    .setPeriodic(15 * 60 * 1000L).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).build())
            jobs.schedule(JobInfo.Builder(IMMEDIATE, service).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setBackoffCriteria(30_000, JobInfo.BACKOFF_POLICY_EXPONENTIAL).build())
        }

        fun cancel(context: Context) {
            val jobs = context.getSystemService(JobScheduler::class.java)
            jobs.cancel(PERIODIC)
            jobs.cancel(IMMEDIATE)
        }
    }
}
