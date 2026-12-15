module geometry
  implicit none
  integer, parameter :: dp = kind(1.0d0)
  type :: point
     real(dp) :: x, y
  end type point
contains
  function dist(a, b) result(d)
    type(point), intent(in) :: a, b
    real(dp) :: d
    d = sqrt((a%x - b%x)**2 + (a%y - b%y)**2)
  end function dist

  subroutine centroid(pts, c)
    type(point), intent(in) :: pts(:)
    type(point), intent(out) :: c
    c%x = sum(pts%x) / size(pts)
    c%y = sum(pts%y) / size(pts)
  end subroutine centroid
end module geometry

module numerics
  implicit none
contains
  recursive function fact(n) result(r)
    integer, intent(in) :: n
    integer(8) :: r
    if (n <= 1) then
       r = 1
    else
       r = n * fact(n - 1)
    end if
  end function fact

  recursive function gcd(a, b) result(g)
    integer, intent(in) :: a, b
    integer :: g
    if (b == 0) then
       g = a
    else
       g = gcd(b, mod(a, b))
    end if
  end function gcd

  subroutine bubble(a)
    integer, intent(inout) :: a(:)
    integer :: i, j, t
    do i = 1, size(a) - 1
       do j = 1, size(a) - i
          if (a(j) > a(j + 1)) then
             t = a(j); a(j) = a(j + 1); a(j + 1) = t
          end if
       end do
    end do
  end subroutine bubble

  function describe(n) result(s)
    integer, intent(in) :: n
    character(len=8) :: s
    select case (n)
    case (:-1)
       s = 'negative'
    case (0)
       s = 'zero'
    case (1, 2, 3)
       s = 'small'
    case (4:9)
       s = 'medium'
    case default
       s = 'large'
    end select
  end function describe
end module numerics

program main
  use geometry
  use numerics
  implicit none
  type(point) :: pts(3), c
  integer :: arr(8), i, n
  n = command_argument_count() + 5
  pts = [point(0.0_dp, 0.0_dp), point(4.0_dp, 0.0_dp), point(4.0_dp, 3.0_dp)]
  call centroid(pts, c)
  print '(A,F8.3,F8.3)', 'centroid', c%x, c%y
  print '(A,F8.3)', 'dist', dist(pts(1), pts(3))
  print *, 'fact', fact(n), 'gcd', gcd(48, 18 + n)
  do i = 1, 8
     arr(i) = mod(i * 7 + n, 11)
  end do
  call bubble(arr)
  print '(8I4)', arr
  do i = -1, 10, 3
     print *, i, describe(i)
  end do
end program main
