Code.require_file("../../test_support/denied_keys_census.ex", __DIR__)

defmodule BoundedAuthorityProtocol.Conformance.DeniedKeysTest do
  # The published fixture keys are protocol policy, so this package owns their deny set.
  # It must keep every thumbprint in the published fixture list, and the only additions are the
  # profiles listed below. The runtime module is generated data; the census lives in test_support.
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.Conformance
  alias BoundedAuthorityProtocol.TestSupport.DeniedKeysCensus

  @published Path.expand("../fixtures/published_fixture_key_thumbprints.txt", __DIR__)

  # Fixture keys of the profiles the published list does not cover.
  @added ~w(
    8Y3EOOCL6oIM7w3u1Sr-L9b6_n0PUgCBNlAOACGCegE
    CG-gOxSTUWkTZI8wUYKx_1t7nLhEbQGaZNKC-2oDRQg
    PvUtejXigLcI-htL3adSHufao5DhV26LfJf2Pl5cdhI
    VzUNNaxFHODh-161mEHiACivDVbVIJ5fn5O7s4USZj4
    W1z3FfMdSN5g095Q6fkssBzA49kVf9jwZRi76SV0Iyw
    qMlBIxcItdXAVwwUs4uvOt5BH9M8b3rZCjdV7APP00A
    qlSL59xQlxlRpv7dOL5yb4AuVtUBZZ_dNHJIHZBCIOs
    s6CdWz8QlVIAnOx7BAMwo2hotrNEEfUGs9jeTUz62gA
    x4P5HIFwDUs7I48-nlNIBsuukHI9NwpuO7NqepfikVo
    yusG2bfQSMPTupsoHuu2Xx2lnN1dhkWZJpUIBwGe8g8
    z4Xr2q_MY9Li8m2uXm_iDcAeBm47bmfjhjbAR4zPbfo
    5UiGPwMCsnZo7w5UKqSZC5P85A1n__oKLH0JiGjTUPQ
    6KIDwTKwGkAK_f_rfiG9xKcbWky3CrzA7cGo-8IopR8
    CzO7lwSkbOE083xMw0Q0rIfSa8E0zRjDKPmQC0C3S3o
    FVJRl0AQRBpZHxrl1hXVkKRfHj9NxZ0HrWMBxyRHGY8
    Lljld_iFq_COlg3G6KXZ93NC9z2Nbk2mrHjUtdVlvrk
    UacpMFNF9l3tWNEixUX9Q4oSZi5oLfpztqsB3wCJoFU
    ZOFXFS7qiwKlybssG6FZIQbNypBa0YVzduvnA1vI_38
    _mekG6Iy-ED9fgHxbt-LtxXQy4r_GRagSqa2qObGAf8
    e5UWC7r_G0NrJM92szTEKXwN9Vi5H7MOD33NrgPDdP4
    et574lSMuMXmWEQiENvZ5YinMnVa5TUHBybhJ8rD3qE
    lZY4UtgM05nlL1PYNv0dpHwZxWtMNZB6SVnhmbFCgv4
    pHrNtmCm4NrE4XhnHhlFPqItUu3WNepm-Tq3AlMsX2Y
    36bOioXCL7CPx8WIwbDAneg76eVpHRAKBC-8mNcLcbw
    ALFaO2BtNb62vkEZ6SJSEhqLqE3oIkBju4Lte8CNmGA
    GalkvWnX_MiWPMdCp-UOS6a5RLz4gJ8h29S0PVVbqD0
    TNu_Cdzqy1Y0w3g2WcvbYWPPvDhDY99RxtyCvheK500
    bGl4xwxkZK5fq6PnFv1txr19y8HXx6_VGpafq8x6mVE
    rPb6noKulWsRgyXhwf_c9wX4f1q4YQZLxbqOoqnx8EE
    6R1wup6TbQAFOz7Q9xLwRiUBiK-ttgfe8Ka6BIVyjVE
    Aac_A28J188pq8bB_Byx5GxF9GMammHtJIINfBgjmFQ
    CjTzl9fyMd7GD8II8wcqK2tCEeZ09iuYY6SV5wiy3bY
    Mt58d-br4X9ZGTyQYWXau5kSoTmkasv1LGYrPD1y3is
    MnTPhNBx3vs9wXALDUYeoQI6UhMXt0NmN0p45vXGi1w
    PimkNXW4Re2YMSU_09z117lIInWlUsWgWEBZCIraUyY
    cnPvL9sDC5T2XdTOZPAFP8bRdx2naVJ-hmtmi8NI-Yg
    de3OAFJrjNXL82Di8taSiGrYq41v8sCheti38e7uHas
    wOcvSHcwNcI5YQ2DkxDFO266nbwyJ-OVBHl6iuZyQgU
    CVqvf0usoaZQBhrpEfiRzSm7W1m8Pzz-mutnPiFiMmg
    l5HtiCzGQjxA1LRPNKUJRxFIJ0WD8Jn6oQWtV_Fbb-I
    U5zE_BxGUiPp464Jk1hxA57SGdKVPtxR4-sIBFf89mM
    zOhVqnXHQsP6JRrvL1t1wX383hwupJ4StNISnhOWPxU
    NTmX-sGT_9Dru9IYE5aRMqqVYFurTsFCbYoXn97Ceko
    -szdd-fDsqCDYlUYswdGnKnqiJl9guVJ5WBcwP7mMQs
    04JB3cb4iButYjtVbdqpvSQ9K8YgJdKx0Z1Bmh-EliY
    3qzefqg93w1XygrQ9XDmTuNaucJO5w5BM3PqlxSHHmw
    6hyRdYQpJK1bpD0wE1KzgqRx-M7q2zhE4aP4_pSrGvg
    7jTI1Cc6_T4lcL3Vui-LXIjwjxL7Yw9lwXS3UE9hnb4
    BijFOG4n5TZI5YFUdZXXjAggc9QUizeJ8TfjVeEk5eI
    H8ThKhnwFuVPHQmiNZkvrd9Z17Y2AxgBNHalzcDjeKg
    I7KjsOfSi21OrcEw9EmL_yncFCdeXdvX9OEmtTBbxPA
    JKdoWtwZtvInJet2yl4rZRjs7MKmW8TX892zgmNMzNY
    Jm1FnOZqimsE-_SIvGsVBPxhnsjwzH_DZrvHCkwxDsk
    Ldzps5EIMvifVjLTUFakaX4WLPQJlVDAk1piZpWIau8
    NzQZIIIF0OiypkbApU9PRFMaqjc8qYNxdMVZeJfrsJo
    O2_mrEIjPfD6ff4uL8G8giuPnVMr854MQEVx3iPHWuA
    Plpdt-hdHpMhHy3GXJdXVpOB119vCWXbk0ggGtX-XWE
    Q6F6D4NRW_v6g6G7qtGWU8Bi4FspOUXfP9i6PoPYHvc
    Qi6O15-0K5_h4RjMthrPIgd54NEO4Fz9FuAY0Ycl5gY
    R4Y3UBpUAOIK9qBz8fGQuZF-uzBYdXKfZwpgv8gl0Fk
    SkmE1SIG5lgDfmPYuPuHEKThYrYf5rqVcdcWgUbrj5Y
    TOlkgiKg3Gp2yNJWwWrLdiqKwwzOAW5v-f1KSTSe-Mk
    X5co-xJA53om2YjyYVnAfKz0E4UCSOfUoLiGpqy7cu4
    Y74HaDa17YAJNjkNdWdIg-j_vWGO7VV8-4lxNIVweBo
    ZfGXhi_bKBXLcmrFZUhraMY8AqUgXOyouxa0r6ynV5Q
    _vcSZm4h8sO9u0GdZqE6HQ7paaN9XxGLBy7_yvDHN2U
    blekNxw4Gy2pUoAMU52IKrHmj-M3Q9wLxr9arYgrnOs
    cfR4eaS9ULUP4Fd7q1HtZVn3LbV0NvXGc3Ms29b7N24
    dZe5dB6r-0f5ThcmiEb6xp1u_H7MCkFBc6wHW0fun6I
    ede4dw-SBm6Kxw7ps--TbMt4X9irdpEKbpYGUqxsIqM
    ejxlgmkWYcTbT4-5FaVtdDLDe0AVmeEy_6THdK-1cRI
    f0xFxfSOTsmpQ08yoldlWRqw-NBXRoCi3WiaSTyjWGQ
    hHlXLa86yI641VEAtvCQpgcjLsxQPqpJGMtc_n6m03I
    j5EFwt0dw3F6mke_gJIkvr6LQwFxPCR3J1y8_WE3keg
    jaHyGfM8-r6cRYoY6amZ3OAn67Wb3pMMS5BFFn7yimA
    kMVg0UVNvIu0nex5X-3cl5hwTAPO_uLkcpctGZU3qFE
    n1a4egPoAygMyxZIMmhioF0igzCL0Y4XJ29EhGBY8Bw
    nFDMrFsRQ62sVlDCPToHE31czAZqEHZN5-k5-qifAbI
    pDKshWwaBdndS8UM3fohpDKyKZ7H4QzCEZxLINHZkWg
    qc-bI7-0ib14cwKgbeMj_sWDmmTCMzc0IfscosLGHOM
    sJmlydJC1N5KMH44XedlcY2d-TtfldxNfVssPPDvz0M
    sgsZPDCbjZWoK7nuSKqvWo-JOwFw2Za0esUYvjrdgUc
    t7HOfdEELqITyKq_hhhnEHQ9QOW-_WEWqJEQ42x8Bas
    wJcfn1edj4GnCd_myLLGWRnjcW6rBE1rn9bI5mPDryY
    wPyMHjdoZVqjkYLoBeBT2-q384vN-9_xnCQsgdR1fB4
    yg21aE4fbx-0uHiS-iKgvbyX609iYxDKfqaw_huwVfs
    38yhx0kXGmti1OU6UvspNkhmG7tMTqbTjgQD7vrrBoA
    TUjyD7lcKTJBfy6798nMOYVpxfBLO1mJoTZmL67i5Rg
    ccYYHfYmxRXFYCJaljE7hYl6E6lgnWeQ0ERXwIbEdp8
    dAKoRF6KsfR3dEUiYi1-D1zi2MlY7qo9KD_iCGV8AYA
    haB0cT4pq9Z6FyDRshs9T2UAAx0ikkulzregbbrk0Z4
  )

  test "the committed module is exactly a fresh render of the census" do
    assert File.read!(DeniedKeysCensus.target()) == DeniedKeysCensus.render(),
           "regenerate with: mix run --no-start scripts/generate_denied_keys.exs --write"

    assert Conformance.denied_public_key_fingerprints() == DeniedKeysCensus.fingerprints()
  end

  test "the set is the published fixture list plus the added profiles' keys, exactly" do
    published =
      @published
      |> File.read!()
      |> String.split("\n", trim: true)
      |> Enum.reject(&String.starts_with?(&1, "#"))
      |> MapSet.new()

    assert MapSet.size(published) == 1169
    set = MapSet.new(Conformance.denied_public_key_fingerprints())
    assert MapSet.size(set) == 1260
    assert MapSet.subset?(published, set)
    assert MapSet.difference(set, published) == MapSet.new(@added)
  end

  test "the list is sorted, unique and made of RFC 7638 base64url thumbprints" do
    list = Conformance.denied_public_key_fingerprints()
    assert list == Enum.sort(Enum.uniq(list))
    assert Enum.all?(list, &Regex.match?(~r/\A[A-Za-z0-9_-]{43}\z/, &1))
  end

  test "membership is exactly the list; anything else is false" do
    list = Conformance.denied_public_key_fingerprints()
    assert Enum.all?(list, &Conformance.denied_public_key_fingerprint?/1)

    [first | _] = list
    refute Conformance.denied_public_key_fingerprint?(first <> "A")
    refute Conformance.denied_public_key_fingerprint?(binary_part(first, 0, 42))
    refute Conformance.denied_public_key_fingerprint?(String.duplicate("A", 43))
    refute Conformance.denied_public_key_fingerprint?("")
    refute Conformance.denied_public_key_fingerprint?(nil)
    refute Conformance.denied_public_key_fingerprint?(String.to_charlist(first))
  end

  test "the retired degenerate fingerprints stay denied" do
    retired = DeniedKeysCensus.retired_degenerate_fingerprints()
    assert length(retired) == 14
    assert Enum.all?(retired, &Conformance.denied_public_key_fingerprint?/1)
  end
end
