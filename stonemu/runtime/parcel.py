"""Pre-encode Framework Parcelables while the guest JNI frame is available."""
from ..errors import ArtifactError


def parceled_list_slice(j, values):
    """Return the exact byte payload written by Framework ParceledListSlice."""
    list_class = j.cls("java/util/List")
    array_class = j.cls("java/util/ArrayList")
    items = j.new(array_class)
    for value in values:
        result = j.call(list_class, items, "add", "(Ljava/lang/Object;)Z", value, kind="Boolean")
        if not result:
            raise ArtifactError("Android ArrayList rejected a ParceledListSlice element")
    slice_class = j.cls("android/content/pm/ParceledListSlice")
    sliced = j.new(slice_class, "(Ljava/util/List;)V", items)
    return j.parcel_bytes(slice_class, sliced)


def parcelable(j, class_name, *args, signature="()V"):
    """Frame one original Framework Parcelable as its writeToParcel payload."""
    clazz = j.cls(class_name.replace(".", "/"))
    value = j.new(clazz, signature, *args)
    return j.parcel_bytes(clazz, value)
