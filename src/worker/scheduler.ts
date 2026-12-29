import { prisma } from "@/lib/prisma";
import { scanQueue, ScanJobData } from "@/lib/queue";
import { buildOrgSettingsForJob } from "@/lib/org-settings-job";
import { computeNextRun } from "@/lib/schedule-utils";
import { logger } from "@/lib/logger";
import { scanAccess } from "@/lib/aws-marketplace/scan-access";
import { awsMarketplaceEnabled } from "@/lib/aws-marketplace/config";

const CHECK_INTERVAL_MS = 60_000; // Check every 60 seconds

/**
 * Scheduler loop: checks for due scan schedules and enqueues jobs.
 * Runs inside the worker process.
 */
export function startScheduler() {
  logger.info("Scan scheduler started (checking every 60s)");

  const interval = setInterval(async () => {
    try {
      await checkDueSchedules();
    } catch (err) {
      logger.error({ err }, "Scheduler tick failed");
    }
  }, CHECK_INTERVAL_MS);

  // Also run immediately on start
  checkDueSchedules().catch((err) => {
    logger.error({ err }, "Initial scheduler check failed");
  });

  // Notifications past retention are removed hourly so the table and the
  // page don't grow without bound.
  const purgeNotifications = async () => {
    try {
      const { purgeOldNotifications } = await import("@/lib/scan-notifications");
      const removed = await purgeOldNotifications();
      if (removed > 0) logger.info({ removed }, "Purged old notifications");
    } catch (err) {
      logger.warn({ err }, "Notification purge failed");
    }
  };
  void purgeNotifications();
  setInterval(() => void purgeNotifications(), NOTIFICATION_PURGE_INTERVAL_MS).unref?.();

  // AWS Marketplace: read subscription events, then report finished hours of
  // usage. Does nothing, and reads nothing, unless the switch is on.
  let awsBusy = false;
  const awsMarketplaceTick = async () => {
    if (!awsMarketplaceEnabled() || awsBusy) return;
    awsBusy = true;
    // Events first, so a subscription that just ended has its open hour sent below.
    try {
      const { drainSubscriptionEvents } = await import(
        "@/lib/aws-marketplace/subscription-events"
      );
      await drainSubscriptionEvents();
    } catch (err) {
      logger.error({ err }, "AWS Marketplace event read failed");
    }
    try {
      const { reportDueUsage } = await import("@/lib/aws-marketplace/usage");
      const settled = await reportDueUsage();
      if (settled > 0) logger.info({ settled }, "Reported AWS Marketplace usage");
    } catch (err) {
      logger.error({ err }, "AWS Marketplace tick failed");
    } finally {
      awsBusy = false;
    }
  };
  void awsMarketplaceTick();
  setInterval(() => void awsMarketplaceTick(), AWS_MARKETPLACE_INTERVAL_MS).unref?.();

  return interval;
}

// About the same pace as DAST's sweep, so a cancelled subscription stops scans within minutes.
const AWS_MARKETPLACE_INTERVAL_MS = 75_000;

const NOTIFICATION_PURGE_INTERVAL_MS = 60 * 60_000;

async function checkDueSchedules() {
  const now = new Date();

  const dueSchedules = await prisma.scanSchedule.findMany({
    where: {
      enabled: true,
      nextRunAt: { lte: now },
    },
    include: {
      project: {
        include: {
          organization: true,
          buildGate: true,
        },
      },
    },
  });

  if (dueSchedules.length === 0) return;

  logger.info({ count: dueSchedules.length }, "Found due scan schedules");

  for (const schedule of dueSchedules) {
    const project = schedule.project;

    // An AWS Marketplace organization whose subscription has ended, or that has
    // no AI key of its own, starts no new scans. One plain line, and the schedule moves on so it is not tried
    // again every minute.
    const access = await scanAccess(project.organizationId);
    if (!access.allowed) {
      logger.info(
        { projectId: project.id, reason: access.reason },
        "Skipping scheduled scan: refused for this AWS Marketplace organization",
      );
      await prisma.scanSchedule.update({
        where: { id: schedule.id },
        data: {
          lastRunAt: now,
          nextRunAt: computeNextRun(schedule.frequency),
        },
      });
      continue;
    }

    // Project must have a repoUrl for scheduled scans
    if (!project.repoUrl) {
      logger.warn(
        { projectId: project.id, projectName: project.name },
        "Skipping scheduled scan: project has no repository URL",
      );
      // Update nextRunAt to avoid re-triggering
      await prisma.scanSchedule.update({
        where: { id: schedule.id },
        data: {
          lastRunAt: now,
          nextRunAt: computeNextRun(schedule.frequency),
        },
      });
      continue;
    }

    try {
      // Get org settings for LLM config
      const orgSettings = await prisma.orgSettings.findUnique({
        where: { organizationId: project.organizationId },
      });

      const { cancelActiveScansForProject } = await import(
        "@/lib/active-project-scans"
      );
      await cancelActiveScansForProject(project.id);

      // Create scan record
      const scan = await prisma.scan.create({
        data: {
          projectId: project.id,
          scanType: schedule.scanType,
          branch: schedule.branch || project.defaultBranch,
          sourceType: "GIT_CLONE",
          sourceRef: project.repoUrl,
          triggeredBy: "scheduler",
          status: "QUEUED",
        },
      });

      // Build job data
      const jobData: ScanJobData = {
        scanId: scan.id,
        projectId: project.id,
        sourceType: "GIT_CLONE",
        sourceRef: project.repoUrl,
        scanType: schedule.scanType as ScanJobData["scanType"],
        repoUrl: project.repoUrl,
        branch: schedule.branch || project.defaultBranch,
        orgSettings: buildOrgSettingsForJob(orgSettings, project.organizationId),
        buildGate: project.buildGate
          ? {
              maxCritical: project.buildGate.maxCritical,
              maxHigh: project.buildGate.maxHigh,
              maxMedium: project.buildGate.maxMedium,
              maxLow: project.buildGate.maxLow,
              failOnNew: project.buildGate.failOnNew,
            }
          : undefined,
      };

      // Enqueue
      const job = await scanQueue.add("scan", jobData, {
        jobId: scan.id,
      });

      await prisma.scan.update({
        where: { id: scan.id },
        data: { jobId: job.id },
      });

      // Update schedule
      await prisma.scanSchedule.update({
        where: { id: schedule.id },
        data: {
          lastRunAt: now,
          nextRunAt: computeNextRun(schedule.frequency),
        },
      });

      logger.info(
        {
          projectId: project.id,
          projectName: project.name,
          scanId: scan.id,
          frequency: schedule.frequency,
        },
        "Scheduled scan enqueued",
      );
    } catch (err) {
      logger.error(
        { err, projectId: project.id },
        "Failed to enqueue scheduled scan",
      );
    }
  }
}
