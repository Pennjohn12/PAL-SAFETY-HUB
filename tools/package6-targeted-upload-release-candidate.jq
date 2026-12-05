# Exact candidate composition only. Input is the admitted, private Service GET.
# This file makes no API call. It must never be fed the masked review projection.
def gates: ["PAL_P6_UPLOAD_ACTIVATION_MODE","PAL_SENSITIVE_VAULT_RETENTION_MODE","PAL_INITIAL_SCAN_RETRY_MODE"];
if .name != "projects/pal-safety-hub-staging/locations/us-central1/services/createpublicintakeuploadv2"
  or .uid != "33a5f4a6-88e8-48c4-8b44-0f99834a782f" or .generation != "6"
  or (.etag|type) != "string" or (.etag|length) == 0 or (.reconciling//false)
  or (.template.containers|length) != 1
  or .template.serviceAccount != "pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com"
  or .latestReadyRevision != (.name+"/revisions/createpublicintakeuploadv2-00005-ril")
  or .latestCreatedRevision != (.name+"/revisions/createpublicintakeuploadv2-00006-csg")
  or .traffic != [{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST",percent:100}]
  or [.trafficStatuses[]|{revision,percent}] != [{revision:"createpublicintakeuploadv2-00005-ril",percent:100}]
  or ([.template.containers[0].env[].name]|length) != ([.template.containers[0].env[].name]|unique|length)
  or any(.template.containers[0].env[]; (.value|type)!="string" or has("valueSource"))
  or ([.template.containers[0].env[]|select(.name=="GCLOUD_PROJECT")|.value] != ["pal-safety-hub-staging"])
  or any(.template.containers[0].env[]; .name as $n|gates|index($n))
then error("P6_RELEASE_BASELINE_DENIED") else
{name,etag,template:(.template
  | .revision="createpublicintakeuploadv2-align-r12"
  | .scaling={minInstanceCount:0,maxInstanceCount:1}
  | .containers[0].image="us-central1-docker.pkg.dev/pal-safety-hub-staging/pal-reviewed-releases/pal-p6-targeted-upload@sha256:53e96da27ebc3eccdd653ffcb08c3b0f1ad063cb89dc1ad6d515c26bf88ef5f9"
  | del(.containers[0].baseImageUri)
  | .containers[0].resources.limits.memory="512Mi"
  | .containers[0].env += [gates[]|{name:.,value:"disabled"}]),
 traffic:[{type:"TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION",revision:"createpublicintakeuploadv2-00005-ril",percent:100}],
 buildConfig:{enableAutomaticUpdates:false}}
end
